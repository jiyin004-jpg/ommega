package top.jiyin004.ommega;

import android.system.keystore2.Domain;
import android.system.keystore2.KeyDescriptor;
import top.jiyin004.ommega.CallerInfo;

interface IMaintenanceService {
    void onUserAdded(in @nullable CallerInfo ctx, in int userId);
    void initUserSuperKeys(in @nullable CallerInfo ctx, in int userId, in byte[] password,
            in boolean allowExisting);
    void onUserRemoved(in @nullable CallerInfo ctx, in int userId);
    void onUserLskfRemoved(in @nullable CallerInfo ctx, in int userId);
    void clearNamespace(in @nullable CallerInfo ctx, in Domain domain, in long nspace);
    void earlyBootEnded(in @nullable CallerInfo ctx);
    void migrateKeyNamespace(in @nullable CallerInfo ctx, in KeyDescriptor source,
            in KeyDescriptor destination);
    void deleteAllKeys(in @nullable CallerInfo ctx);
    long[] getAppUidsAffectedBySid(in @nullable CallerInfo ctx, in int userId, in long sid);
    void onUserPasswordChanged(in @nullable CallerInfo ctx, in int userId,
            in @nullable byte[] password);
    // Hook observations from an injected process travel back this way. An app-domain target
    // cannot write the keystore log file (0700 directory) and logcat stays empty for the
    // injected image, so RPC is the only channel that makes them visible at all. One string:
    // the hook formats its own line. No caller context: the observation is about someone
    // else's transaction, and the peer is already identified by the socket itself.
    void reportHookEvent(in String message);

    // 宿主拦到一笔 SOTER HAL 调用后，问 daemon 这笔该由谁答。回的是一个自描述的小 blob
    // （第一个字节是结论：0 = 后面跟着远程答案、1 = 用 A 端本地自签、2 = 透传看 HAL），
    // 布局在 `common/src/soter_relay.rs`，payload 与 daemon 共用那一份实现。
    //
    // 决策为什么在 daemon 这边：宿主是 uid 1000，配置和数据根在 0770 的 keystore 目录里，
    // 它根本打不开（debug_logging 就是为此另做了一份 log_flag 副本）；daemon 又盯着那个
    // 文件，所以 WebUI 改完开关下一笔调用就按新值走。没有 caller context 要查：能走到
    // 这里的 peer 已经过了 socket 鉴权，跟 reportHookEvent 同理。
    byte[] forwardSoter(in String request);

    // Retain the transaction number for old clients. Full-store writes are rejected.
    boolean writeSoterStore(in String text);

    // null means the store does not exist. Unreadable storage returns an error.
    @nullable String readSoterStore();

    // 数据根里其它小件（log_flag / config / soter_ok / soter_counter / cpu_id …）
    // 的按名读写。只认单层文件名，daemon 那边按数据根拼路径并挡掉越界。
    // app 域的那半边全靠这一对活着：它连目录都进不去。
    @nullable String readState(in String name);
    boolean writeState(in String name, in String data);

    // app 域加不了 counter（它进不去数据根，而这个号必须单调递增）。这边拿与注入器
    // 那一份相同的 flock 和文本格式去加，算完把新值带回去；回 -1 = 没落盘，调用方只留内存。
    long bumpCounter(in int uid, in long memoryFloor);

    // Apply one typed change under the same storage lock used by direct writers.
    // false means a create-only operation found an existing key.
    boolean updateSoterStore(in String attk, in String change);
    @nullable String readSoterStoreEntry(in String attk, in String section, in String key);
}
