# tls-session-ticket-rotation-validator

边缘代理集群 TLS 1.3 session ticket 轮换的模拟器与安全/性能验证器。纯 Python
标准库实现，无第三方依赖。

## 威胁模型与需求

轮换 ticket 密钥时，旧密钥可能仍被部分代理接受；客户端跨集群恢复会话并发送
early data，旧 ticket 绑定旧后端身份；一个代理删除旧密钥后，另一个代理又用
缓存重新签发；错误租户的 mTLS 会话被恢复，early data 在后端切换后被重放。

验证器强制以下不变量：

1. 每条恢复会话必须匹配**当前有效** ticket 密钥、服务身份、租户和信任代次；
2. 撤销/轮换后的旧密钥不能继续恢复会话，也不能签发新 ticket；
3. 跨代理缓存不能复活旧权限（撤销是终态且带代次日志）；
4. early data 单次有效，身份或后端切换后重放不会再次执行；
5. 任何恢复失败都回退完整握手，绝不降级到错误会话；
6. 轮换 3 秒内全集群收敛；
7. 轮换后握手吞吐 >= 基线 80%，P99 延迟 <= 基线 110%；
8. ticket、会话缓存、撤销记录、等待握手队列均有硬性内存上限；
9. 未受影响的监听器保持正常服务。

## 模块结构

| 文件 | 职责 |
| --- | --- |
| `edge_tls/crypto.py` | HKDF 派生密钥、HMAC 流加密、全头认证票据的封装/解封与绑定校验 |
| `edge_tls/keystore.py` | 单代理密钥状态机：`ACTIVE` / `ACCEPTING` / `REVOKED`，撤销终态与代次日志 |
| `edge_tls/cluster.py` | 集群轮换控制器：两阶段协议（先全网 ACCEPTING，再 ACTIVE + 全网撤销） |
| `edge_tls/proxy.py` | 监听器恢复决策（七项绑定检查）、early data 防重放、完整握手回退、有界队列 |
| `edge_tls/replay.py` | 单次 early-data 防重放缓存（有界 LRU + TTL，集群共享视图） |
| `edge_tls/bounded.py` | 有界 LRU 缓存与有界 FIFO 队列（背压而非无限增长） |
| `edge_tls/benchmark.py` | 配对多轮中位数基准：收敛时间、吞吐比、P99 延迟比 |
| `edge_tls/validator.py` | 端到端安全检查清单 CLI |

## 关键设计

**两阶段轮换。** 新代次先以 `ACCEPTING` 安装到所有代理（只接受恢复、不签发），
全部确认后再提升为 `ACTIVE`，同时把旧代次在全网置为 `REVOKED`。撤销随单调
递增的集群版本号推送，代理先应用撤销再导入密钥，因此同一批次中陈旧缓存重新
发布的旧密钥也会被拒绝。

**终态撤销。** `REVOKED` 不可逆转；即使本地从未持有该代次密钥，撤销日志也会
记录代次，后续任何 `import_peer_key` 都抛 `RevokedKeyError`。信任代次
（trust epoch）单调递增，证书/mTLS 信任变更后旧 epoch 的 ticket 直接失效。

**票据绑定。** 票据认证覆盖 key generation、trust epoch、服务身份、租户、
session id 与过期时间；恢复时依次校验信任代次、集群撤销状态、密钥状态、身份、
租户和本地会话缓存，任一失败即返回完整握手决策。

**Early data 防重放。** 以 `HMAC(session_id, ClientHello nonce)` 为令牌，集群
共享的有界缓存保证令牌只被消费一次；恢复被拒绝时 early data 直接丢弃，不会
在切换后的后端执行。

**有界内存。** 会话缓存（LRU）、防重放缓存、撤销日志和等待握手队列都有显式
容量；队列满时产生背压并立即执行完整握手，而不是排队无界状态。

## 运行

```bash
# 端到端安全检查 + 性能基准
python3 -m edge_tls.validator

# 测试套件（标准库 unittest，无需安装依赖）
python3 -m unittest discover -s tests -v

# 环境内有 pytest 时同样兼容
pytest -q
```

## 性能测量方法

模拟单次握手在微秒级，系统调度噪声会主导单个样本。基准因此构建两个完全相同
的舰队：一个保持在代次 0（基线），一个执行轮换；两侧执行字节级相同的密码学
工作量（完整握手 + 刚签发票据的恢复），仅密钥代次不同。每轮交替测量顺序并
配对计算比值，最终取 15 轮中位数，使调度抖动在比值中相互抵消。
