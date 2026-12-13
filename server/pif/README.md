# PIF 设备表（服务器侧）

A 端的「刷新列表」只从**我们自己的服务器**取这两类文件，不再访问 GitHub：

```
GET /pif/device_list.json           -> device_list.json
GET /pif/device_prop/<product>.prop -> device_prop/<product>.prop
```

服务器按 `OMMEGA_PIF_DIR`（默认 `/srv/ommega/pif`）读盘，所以部署时把这个目录同步过去即可。

## 维护

- `device_list.json`：`[{"model": "...", "product": "..."}, ...]`，机型与 product 的对应关系
- `device_prop/<product>.prop`：对应机型的指纹字段（FINGERPRINT / MANUFACTURER / MODEL / SECURITY_PATCH …）

更新方式：在服务器上按上游镜像拉一份新快照，覆盖本目录后提交；线上目录再同步一次。
A 端只会按 `/pif/...` 这两个路径取，主机/前缀可用 config 里的 `pif_base` 覆盖（默认
`https://jiyin004.dedyn.io/pif`）。
