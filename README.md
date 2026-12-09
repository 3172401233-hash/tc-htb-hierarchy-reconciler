# tc-htb-hierarchy-reconciler

在持续流量下版本化替换 Linux `tc` HTB 层级，并保证期望配置、内核 qdisc/class/filter 与流量结果一致。

## 解决的问题

直接执行 `tc qdisc del dev IF root` 后重建整棵 HTB 树，会出现三个危险窗口：

- 删除旧 class 后，仍有 filter 或在途报文指向失效 `classid`；
- root qdisc 消失期间报文绕过 HTB，形成未配置的突发；
- 控制器在多步命令中途被 kill，本地版本指针、WAL 与内核实际树停在不同版本。

本项目使用“稳定外层 root + 代际树 + 单条 catch-all 选择器切换 + 持久化事务”消除这些窗口。

## 切换模型

```text
eth0 root HTB 1:（长期保留，不随版本删除）
├── class 1:99                 显式安全兜底 class（小 burst/ceil）
├── class 1:10  gate(G=10)     v1 外层聚合 gate
│   └── qdisc HTB 10:          v1 内层策略树
│       ├── class 10:99        未匹配流量默认 class
│       ├── class 10:10        business
│       └── class 10:20        bulk
└── class 1:11  gate(G=11)     v2 外层聚合 gate（先安装，不接流量）
    └── qdisc HTB 11:          v2 内层策略树
        ├── class 11:99
        ├── class 11:10
        └── class 11:20

外层 selector：
  tc filter add dev eth0 parent 1: protocol all pref <新优先级> matchall flowid 1:11
```

关键不变量：

- 外层 root HTB 在正常版本替换中从不删除；新代际完整安装并审计通过后才切换。
- 新选择器使用更小的 `pref`，以一条 `filter add` 插入；旧选择器仍存在并被高优先级规则遮蔽，切换瞬间没有“无分类器”窗口。
- 每棵内层树都有显式 default class 和显式 `burst/cburst/quantum`，不依赖 tc 的隐式大突发。
- 所有 filter 的 `flowid` 必须解析到当前代际真实存在的 class；审计会扫描设备上的悬空 filter。
- 上一代完整树和选择器默认保留为热回滚目标；失败后通常只需删除/切换一条外层选择器，隔离 veth 实测约 50–120 ms。
- `state.json` 原子替换，`journal.jsonl` 记录事务；SIGKILL 后可执行 `recover`：切点完成且审计通过则提交新世代，否则回到最后提交的旧世代。

## 配置格式

JSON 或 YAML 均可，示例见 `examples/htb-policy-v1.json` 和 `examples/htb-policy-v2.json`。速率支持 `bit/kbit/mbit/gbit`；`burst` 建议直接写字节数。`matches` 支持 `dport`、`sport`、`ip_proto`、`src`、`dst`、`fw_mark` 和原始 u32 tokens。

## 命令行

```bash
python3 -m htb_reconciler.cli --state-dir /var/lib/htb-reconciler apply \
  --config examples/htb-policy-v1.json --interface eth0

python3 -m htb_reconciler.cli --state-dir /var/lib/htb-reconciler status \
  --config examples/htb-policy-v1.json

python3 -m htb_reconciler.cli --state-dir /var/lib/htb-reconciler apply \
  --config examples/htb-policy-v2.json --interface eth0

python3 -m htb_reconciler.cli --state-dir /var/lib/htb-reconciler rollback

python3 -m htb_reconciler.cli --state-dir /var/lib/htb-reconciler recover \
  --config examples/htb-policy-v2.json --mode auto
```

命令需要 `CAP_NET_ADMIN`/root；非 root 且配置了免密 sudo 时可加 `--sudo`，也可用 `--netns NAME` 操作命名空间。

故障注入：

```bash
python3 -m htb_reconciler.cli --state-dir state apply --config policy.json \
  --fault-point after-cutover --fault-mode exception

python3 -m htb_reconciler.cli --state-dir state apply --config policy.json \
  --fault-point after-cutover --fault-mode kill
```

故障点包括 `after-install`、`cutover`、`cutover-selector-add` 和 `after-cutover`。

## 测试与真实验收

```bash
bash scripts/run_unit_tests.sh
bash scripts/run_acceptance.sh --duration 12 --chaos-rounds 6
```

无特权用户会自动进入 `unshare -Urn` 用户网络命名空间；root 可直接运行。验收器创建 veth 和独立接收命名空间，同时运行 TCP 业务回声、UDP 视频、控制流和打满 bulk class 的 UDP 流，反复 SIGKILL/注入故障并恢复，检查：

- 业务 TCP P99 增幅 ≤ 10%，并有足够样本；
- 饱和 bulk class 的 tc 计数速率误差 < 3%；
- 无悬空 filter、无 root HTB 缺失、无旧非活动 class 计数增长；
- 自动/显式回滚耗时 < 2 s；
- 多次中断后最终审计为 `ok=true`。

## 作为库使用

```python
from htb_reconciler import PolicySpec, StateStore, TcBackend, Reconciler

spec = PolicySpec.from_dict(policy_dict)
store = StateStore("/var/lib/htb-reconciler")
reconciler = Reconciler(TcBackend(), store)
result = reconciler.apply(spec)
assert result.ok, result.error
rollback = reconciler.rollback()
assert rollback.ok and rollback.elapsed_ms < 2000
```

## 运维注意

- 工具只管理自己创建的稳定 root 和代际句柄；若接口已有非 HTB root qdisc（例如多队列 `mq`），应先确认替换策略。
- 状态目录需位于持久文件系统，不要在重启后删除。
- 控制器异常退出后，应由外部编排执行 `htb-reconciler recover --config <current-desired.json>`。
