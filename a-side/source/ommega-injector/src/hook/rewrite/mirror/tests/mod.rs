use super::*;
use crate::hook::rewrite::tests::{raw_parts, route_state_test_guard};

#[test]
fn mirror_recovery_retries_sensitive_events_in_global_sequence() {
    let _guard = route_state_test_guard();
    let caller = CallerInfo {
        uid: 1000,
        sid: "u:r:keystore:s0".into(),
        pid: 2000,
    };

    reserve_mirror_update(MirrorStateKind::Maintenance)
        .expect("onUserAdded should reserve")
        .enqueue(MirrorReplayEvent::Maintenance {
            request: ParsedMaintenanceRequest::OnUserAdded { user_id: 10 },
            caller: caller.clone(),
        })
        .expect("onUserAdded should queue");
    reserve_mirror_update(MirrorStateKind::Maintenance)
        .expect("initUserSuperKeys should reserve")
        .enqueue(MirrorReplayEvent::Maintenance {
            request: ParsedMaintenanceRequest::InitUserSuperKeys {
                user_id: 10,
                password: vec![1, 2, 3],
                allow_existing: false,
            },
            caller: caller.clone(),
        })
        .expect("initUserSuperKeys should queue");
    reserve_mirror_update(MirrorStateKind::Authorization)
        .expect("onUserStorageLocked should reserve")
        .enqueue(MirrorReplayEvent::Authorization {
            request: ParsedAuthorizationRequest::OnUserStorageLocked { user_id: 10 },
            caller: caller.clone(),
        })
        .expect("onUserStorageLocked should queue");

    let mut executed = Vec::new();
    let mut fail_sensitive = true;
    assert!(recover_mirror_state_with(&mut |event| {
        let method = event.method();
        executed.push(method.clone());
        if fail_sensitive && method == "InitUserSuperKeys" {
            fail_sensitive = false;
            return Err(anyhow::Error::new(StatusCode::DeadObject));
        }
        Ok(())
    })
    .is_err());
    assert_eq!(executed, ["OnUserAdded", "InitUserSuperKeys"]);

    {
        let mut state = MIRROR_RECOVERY_STATE
            .lock()
            .expect("mirror recovery state poisoned");
        assert_eq!(state.maintenance.pending.len(), 1);
        assert_eq!(state.authorization.pending.len(), 1);
        let pending = state
            .maintenance
            .pending
            .front_mut()
            .expect("sensitive replay should remain queued");
        assert!(pending.retry_not_before.is_some());
        let Some(MirrorReplayEvent::Maintenance {
            request: ParsedMaintenanceRequest::InitUserSuperKeys { password, .. },
            caller: queued_caller,
        }) = &pending.event
        else {
            panic!("sensitive replay should retain its exact in-memory event");
        };
        assert_eq!(password, &[1, 2, 3]);
        assert_eq!(queued_caller.uid, caller.uid);
        assert_eq!(queued_caller.pid, caller.pid);
        assert_eq!(queued_caller.sid, caller.sid);
    }
    assert!(mirror_state_dirty(MirrorStateKind::Authorization));
    assert!(mirror_state_dirty(MirrorStateKind::Maintenance));

    let mut early_attempts = 0;
    assert!(recover_mirror_state_with(&mut |_| {
        early_attempts += 1;
        Ok(())
    })
    .is_err());
    assert_eq!(early_attempts, 0, "retry deadline must preserve FIFO");

    MIRROR_RECOVERY_STATE
        .lock()
        .expect("mirror recovery state poisoned")
        .maintenance
        .pending
        .front_mut()
        .expect("sensitive replay should remain queued")
        .retry_not_before = None;
    recover_mirror_state_with(&mut |event| {
        executed.push(event.method());
        Ok(())
    })
    .expect("in-memory mirror events should drain in global sequence order");

    assert_eq!(
        executed,
        [
            "OnUserAdded",
            "InitUserSuperKeys",
            "InitUserSuperKeys",
            "OnUserStorageLocked",
        ]
    );
    assert!(!mirror_state_dirty(MirrorStateKind::Authorization));
    assert!(!mirror_state_dirty(MirrorStateKind::Maintenance));
    assert!(ensure_mirror_state_recovered().is_ok());
}

#[test]
fn mirror_reservation_holds_global_order_and_lost_reply_fails_closed() {
    let _guard = route_state_test_guard();
    let caller = CallerInfo {
        uid: 1000,
        sid: String::new(),
        pid: 2000,
    };
    let earlier = reserve_mirror_update(MirrorStateKind::Authorization)
        .expect("authorization update should reserve");
    reserve_mirror_update(MirrorStateKind::Maintenance)
        .expect("maintenance update should reserve")
        .enqueue(MirrorReplayEvent::Maintenance {
            request: ParsedMaintenanceRequest::OnUserRemoved { user_id: 11 },
            caller,
        })
        .expect("later System reply should publish its event");

    let mut replayed = 0;
    assert!(recover_mirror_state_with(&mut |_| {
        replayed += 1;
        Ok(())
    })
    .is_err());
    assert_eq!(replayed, 0);
    assert!(
        MIRROR_RECOVERY_STATE
            .lock()
            .expect("mirror recovery state poisoned")
            .next_worker_wait(Instant::now())
            .is_none(),
        "the worker must sleep while an earlier System reply is outstanding"
    );

    earlier.cancel();
    recover_mirror_state_with(&mut |_| {
        replayed += 1;
        Ok(())
    })
    .expect("canceling a failed System call should unblock the later event");
    assert_eq!(replayed, 1);

    drop(
        reserve_mirror_update(MirrorStateKind::Authorization)
            .expect("lost authorization update should reserve"),
    );
    let state = MIRROR_RECOVERY_STATE
        .lock()
        .expect("mirror recovery state poisoned");
    assert!(state.authorization.poisoned);
    assert!(state.authorization.pending.is_empty());
    drop(state);
    assert!(ensure_mirror_state_recovered().is_err());
}

#[test]
fn full_mirror_queue_rejects_only_the_new_system_mutation() {
    let _guard = route_state_test_guard();
    let caller = CallerInfo {
        uid: 1000,
        sid: String::new(),
        pid: 2000,
    };
    for _ in 0..MAX_PENDING_MIRROR_REPLAYS {
        reserve_mirror_update(MirrorStateKind::Authorization)
            .expect("queue slot should reserve")
            .enqueue(MirrorReplayEvent::Authorization {
                request: ParsedAuthorizationRequest::OnUserStorageLocked { user_id: 10 },
                caller: caller.clone(),
            })
            .expect("reserved event should queue");
    }

    assert!(reserve_mirror_update(MirrorStateKind::Authorization).is_err());
    assert!(
        !MIRROR_RECOVERY_STATE
            .lock()
            .expect("mirror recovery state poisoned")
            .authorization
            .poisoned,
        "a request rejected before System execution must not poison existing recovery"
    );

    let mut replayed = 0;
    recover_mirror_state_with(&mut |_| {
        replayed += 1;
        Ok(())
    })
    .expect("the existing queue should remain recoverable");
    assert_eq!(replayed, MAX_PENDING_MIRROR_REPLAYS);
    assert!(ensure_mirror_state_recovered().is_ok());
}

#[test]
fn non_ok_system_reply_cancels_mirror_reservation() {
    let _guard = route_state_test_guard();
    let mut reply = parcel::build_status_reply(&Status::new_service_specific_error(
        ResponseCode::SYSTEM_ERROR.0,
        None,
    ))
    .expect("error reply should build");
    let (data, data_size, offsets, offsets_size) = raw_parts(&mut reply);
    let mut tr: binder_transaction_data = unsafe { std::mem::zeroed() };
    tr.data.ptr.buffer = data as libc::c_ulong;
    tr.data.ptr.offsets = offsets as libc::c_ulong;
    tr.data_size = data_size;
    tr.offsets_size = offsets_size;
    let mut call = PendingAuthorizationCall {
        request: ParsedAuthorizationRequest::AddAuthToken {
            auth_token: Default::default(),
        },
        method: AuthorizationMethod::AddAuthToken,
        caller: CallerInfo {
            uid: 1000,
            sid: String::new(),
            pid: 2000,
        },
        mirror_update: Some(
            reserve_mirror_update(MirrorStateKind::Authorization)
                .expect("authorization update should reserve"),
        ),
    };

    assert!(unsafe { build_authorization_reply_mirror(&tr, &mut call) }
        .expect("System error reply should parse")
        .is_none());
    assert!(call.mirror_update.is_none());
    assert!(ensure_mirror_state_recovered().is_ok());
}

#[test]
fn mirror_business_error_drops_event_and_keeps_routes_open() {
    let _guard = route_state_test_guard();
    reserve_mirror_update(MirrorStateKind::Maintenance)
        .expect("onUserRemoved should reserve")
        .enqueue(MirrorReplayEvent::Maintenance {
            request: ParsedMaintenanceRequest::OnUserRemoved { user_id: 11 },
            caller: CallerInfo {
                uid: 1000,
                sid: String::new(),
                pid: 2000,
            },
        })
        .expect("onUserRemoved should queue");

    let mut replayed = 0;
    recover_mirror_state_with(&mut |_| {
        replayed += 1;
        Err(anyhow::Error::new(Status::new_service_specific_error(
            7, None,
        )))
    })
    .expect("a business rejection must not fail-close the ommega routes");
    assert_eq!(replayed, 1, "the rejected update is attempted exactly once");

    let state = MIRROR_RECOVERY_STATE
        .lock()
        .expect("mirror recovery state poisoned");
    assert!(
        !state.maintenance.poisoned,
        "a definite business rejection must only drop its own event"
    );
    assert!(state.maintenance.pending.is_empty());
    drop(state);
    assert!(!mirror_state_dirty(MirrorStateKind::Authorization));
    assert!(!mirror_state_dirty(MirrorStateKind::Maintenance));
    assert!(ensure_mirror_state_recovered().is_ok());
}

/// 有 worker 正在补发时，调用要等它排空再放行，而不是立刻报 busy。
#[test]
fn a_busy_recovery_is_waited_out_then_served() {
    let _guard = route_state_test_guard();
    let caller = CallerInfo {
        uid: 1000,
        sid: "u:r:keystore:s0".into(),
        pid: 2000,
    };
    reserve_mirror_update(MirrorStateKind::Authorization)
        .expect("authorization update should reserve")
        .enqueue(MirrorReplayEvent::Authorization {
            request: ParsedAuthorizationRequest::OnUserStorageLocked { user_id: 10 },
            caller,
        })
        .expect("queued event should publish");
    set_lane_draining(MirrorStateKind::Authorization, true);

    let drainer = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(50));
        drain_lane_for_tests(MirrorStateKind::Authorization);
    });

    let started = Instant::now();
    assert!(
        ensure_mirror_state_recovered_with(Duration::from_secs(2)).is_ok(),
        "补发排空之后这笔调用应被放行"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(40),
        "放行前确实等过补发，而不是一看到 draining 就拒"
    );
    drainer.join().expect("drainer thread should finish");
}

/// 补发一直没进展时，等满上限后退回旧的 busy，不能把调用方永远挂住。
#[test]
fn a_stuck_busy_recovery_still_reports_busy_after_the_wait_limit() {
    let _guard = route_state_test_guard();
    set_lane_draining(MirrorStateKind::Maintenance, true);
    let error = ensure_mirror_state_recovered_with(Duration::from_millis(20))
        .expect_err("等满上限仍忙就得报错");
    assert!(
        error.to_string().contains("busy"),
        "超时后的错误要还是原来那句 busy: {error}"
    );
}

/// 队列里有待补发事件、worker 一直不动：等满上限后报 pending。
#[test]
fn a_pending_recovery_without_progress_reports_pending_after_the_wait_limit() {
    let _guard = route_state_test_guard();
    // 只留下“已预约但还没拿到 System 答复”的占位：worker 拿它没办法，排队也不会消失。
    let _reservation = reserve_mirror_update(MirrorStateKind::Authorization)
        .expect("authorization update should reserve");

    let error = ensure_mirror_state_recovered_with(Duration::from_millis(20))
        .expect_err("没有进展时等满上限要报错");
    assert!(
        error.to_string().contains("pending"),
        "这条应报 pending 而不是 busy: {error}"
    );
}

/// poisoned 是终态：不等待，立刻按 fail-closed 拒绝。
#[test]
fn a_poisoned_recovery_fails_closed_without_waiting() {
    let _guard = route_state_test_guard();
    drop(
        reserve_mirror_update(MirrorStateKind::Authorization)
            .expect("lost authorization update should reserve"),
    );
    let started = Instant::now();
    let error =
        ensure_mirror_state_recovered_with(Duration::from_secs(2)).expect_err("poisoned 必须拒绝");
    assert!(
        error.to_string().contains("poisoned"),
        "错误要指明是 poisoned: {error}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "poisoned 不该等满整个上限"
    );
}
