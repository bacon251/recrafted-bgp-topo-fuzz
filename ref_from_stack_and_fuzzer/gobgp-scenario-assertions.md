# GoBGP 真机场景测试（scenario_test）断言约束清单

> 来源：`~/gobgp`，v4.11.0（`53ceb78f`），测试目录 `test/scenario_test/`、辅助库 `test/lib/`。
> 每条给出：检查项 → 通过判据 → 实际代码（文件:行号）。

---

## 0. 测试底盘

**运行方式**：pytest 驱动，每个用例起 2~15 个 Docker 容器；被测端是 GoBGP 容器，对端通常是 ExaBGP 容器（可以注入任意属性、甚至裸十六进制）或 Quagga 容器。一个文件测一个 feature。

**所有断言都建立在"异步 + 轮询"之上**，因为 BGP 是最终一致的。三个原语：

```python
# test/lib/base.py:157  轮询直到 f() 为真，超时抛异常
def wait_for(f, timeout=DEFAULT_WAIT_TIMEOUT, interval=1, timeout_message='timeout'):
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        if f():
            return
        ...
        time.sleep(delay)

# test/lib/base.py:190  断言重试：失败就重来，超过 t 次才真正失败
def assert_several_times(f, t=DEFAULT_ASSERT_RETRIES, s=1):
    e = AssertionError
    for _ in range(scale_count(t)):
        try:
            f()
        except AssertionError as ae:
            time.sleep(s)
            e = ae
        else:
            return
    raise e
```

**"通过"的统一定义**：在 `wait_for` 超时之前达到期望状态，或在 `assert_several_times` 的重试次数内断言不抛异常。超时时间可被 `--timeout-scale` 整体放大（`conftest.py`），重试次数同理。

---

## 1. 按操作归类的断言清单

### 1.1 会话（建立 / 断开 / 重连）

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 建邻居后进入 Established | `state == BGP_FSM_ESTABLISHED` | `bgp_router_test.py:90` |
| 对端宕机后状态迁移 | `state == BGP_FSM_IDLE`（或 `ACTIVE`） | `bgp_router_test.py:218`、`bgp_router_test.py:287` |
| disable/enable 后状态 | 先 IDLE，enable 后回 ESTABLISHED | `bgp_router_test.py:215-235` |
| 会话建立是后续断言的前置 | 每个 `setUpClass` 后第一个 `test_01` 都是它 | 全部场景文件 |

```python
# bgp_router_test.py:88-90
for q in self.quaggas.values():
    self.gobgp.wait_for(expected_state=BGP_FSM_ESTABLISHED, peer=q)
    self.assertEqual(state, BGP_FSM_ESTABLISHED)
```

```python
# bgp_router_test.py:286-287  对端进程被 kill 后的判据
q3.stop()
self.gobgp.wait_for(expected_state=BGP_FSM_ACTIVE, peer=q3)
```

### 1.2 增加路由（announce）

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 全局 RIB 出现该前缀 | `len(dst) == 1` 且 `len(dst[0]['paths']) == 1` | `bgp_router_test.py:197-200` |
| 本机起源路由的 next-hop | `path['nexthop'] == '0.0.0.0'` | `bgp_router_test.py:202` |
| 本机起源路由的 AS_PATH | `len(path['aspath']) == 0` | `bgp_router_test.py:203` |
| 前缀集合完整 | `len(global_rib) == len(quaggas)`，且每条前缀 `in global_rib` | `bgp_router_test.py:113-116` |
| 本地 RIB（route-server 的 local-rib） | `len(local_rib) == len(quaggas) - 1` | `route_server_test.py:89` |

```python
# bgp_router_test.py:193-203
def test_10_originate_path(self):
    self.gobgp.add_route('10.10.0.0/24')
    dst = self.gobgp.get_global_rib('10.10.0.0/24')
    self.assertEqual(len(dst), 1)
    self.assertEqual(len(dst[0]['paths']), 1)
    path = dst[0]['paths'][0]
    self.assertEqual(path['nexthop'], '0.0.0.0')
    self.assertEqual(len(path['aspath']), 0)
```

### 1.3 撤销路由 / 撤销后不残留

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 邻居 down 后，该邻居带来的前缀从全局 RIB 消失 | 每条 `len(dst) == 0` | `bgp_router_test.py:224` |
| 撤销后不再向其他邻居继续通告 | 其他邻居的 `get_adj_rib_out(route)` 长度为 0 | `bgp_router_test.py:229-230` |
| 撤销后等一段时间仍不残留 | `time.sleep(3)` 之后再断言 | `bgp_router_test.py:221` |
| add-path 撤销只撤对应 path-id | `del_route(route, identifier=10)` 后条数变化 | `addpath_test.py:179`、`:302` |

```python
# bgp_router_test.py:215-231
def test_12_disable_peer(self):
    q1 = self.quaggas['q1']
    self.gobgp.disable_peer(q1)
    self.gobgp.wait_for(expected_state=BGP_FSM_IDLE, peer=q1)

    time.sleep(3)

    for route in q1.routes.keys():
        dst = self.gobgp.get_global_rib(route)
        self.assertEqual(len(dst), 0)

        for q in self.quaggas.values():
            if q is q1:
                continue
            paths = self.gobgp.get_adj_rib_out(q, route)
            self.assertEqual(len(paths), 0)
```

### 1.4 路由属性（值级别）

| 属性 | 检查项 | 通过判据 | 出处 |
|---|---|---|---|
| NEXT_HOP | eBGP 出方向改写成本地地址 | `path['nexthop'] == 本端接口地址` | `bgp_router_test.py:212` |
| AS_PATH | eBGP 出方向加上自己的 AS | `path['aspath'] == [self.gobgp.asn]` | `bgp_router_test.py:213` |
| AS_PATH | 特定场景的完整序列 | `aspath == [100,100,100,100]` 等 | `aspath_test.py:152`、`:170` |
| LOCAL_PREF | iBGP 内保持设定值 | `local_pref['value'] == 1000` | `bgp_router_test.py:261` |
| LOCAL_PREF | eBGP 侧回落到默认值 | `local_pref['value'] == 100` | `bgp_router_test.py:272` |
| MED | 跨 AS 保持 | `med['metric'] == 2000` | `bgp_router_test.py:263` |
| COMMUNITY | 存在性 | `community_exists(path, '65100:10') == True` | `global_policy_test.py:171` |
| 联邦 AS_PATH | 序列内容 | `paths[0]['aspath'] == [65001, 10]` | `bgp_confederation_test.py:143` |
| 任意属性 | 按属性类型取出后比对字段 | `extract_path_attribute(path, BGP_ATTR_TYPE_*)` | `test/lib/gobgp.py:50` |

```python
# bgp_router_test.py:251-274  一次测试里同时校验 iBGP 与 eBGP 两种行为
g1.add_route('10.20.0.0/24', local_pref=1000, med=2000)

# iBGP peer
path = g2.get_global_rib('10.20.0.0/24')[0]['paths'][0]
local_pref = extract_path_attribute(path, BGP_ATTR_TYPE_LOCAL_PREF)
self.assertEqual(local_pref['value'], 1000)
med = extract_path_attribute(path, BGP_ATTR_TYPE_MULTI_EXIT_DISC)
self.assertEqual(med['metric'], 2000)

# eBGP peer
path = q1.get_global_rib('10.20.0.0/24')[0]
local_pref = extract_path_attribute(path, BGP_ATTR_TYPE_LOCAL_PREF)
self.assertEqual(local_pref['value'], 100)   # 默认值 100
med = extract_path_attribute(path, BGP_ATTR_TYPE_MULTI_EXIT_DISC)
self.assertEqual(med['metric'], 2000)
```

```python
# global_policy_test.py:38-45  属性断言的通用写法
def community_exists(path, com):
    a, b = com.split(':')
    com = (int(a) << 16) + int(b)
    for a in path['attrs']:
        if a['type'] == BGP_ATTR_TYPE_COMMUNITIES and com in a['communities']:
            return True
    return False
```

### 1.5 路由过滤 / 策略

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 策略拒绝后，出方向没有路由 | `len(get_adj_rib_out(peer)) == 0` | `global_policy_test.py:87-89` |
| 默认动作生效 | `global policy export add default reject` 后 adj-rib-out 为 0 | `global_policy_test.py:68`、`:146` |
| 只向指定邻居通告 | 被选中的邻居有、其他邻居没有 | `global_policy_test.py:136-154` |
| 策略修改属性后，值正确 | `community_exists(path, '65100:10')` | `global_policy_test.py:171` |
| 策略设置 local-pref 后，值正确 | `local_pref['value'] == 300` | `global_policy_test.py:186`、`:192-198` |
| 条件匹配（prefix-set / as-path / community） | 命中则拒绝，RIB 条数为 0 | `route_server_policy_test.py:102-114`、`:569-575`、`:778-785` |

```python
# global_policy_test.py:136-154
gobgp policy statement st0 add condition neighbor ns0
gobgp policy statement st0 add action accept
gobgp policy statement st0 add action community add 65100:10

# 之后分别检查：选中的邻居收到且带 community，其他邻居收不到
assertTrue(community_exists(path, '65100:10'))
assertFalse(community_exists(path, '65100:10'))
```

```python
# route_server_policy_test.py:102-114  prefix-set 拒绝
ps0 = {'prefix-set-name': 'ps0',
       'prefix-list': [{'ip-prefix': '10.0.0.0/24', 'masklength-range': '24..24'}]}
statement = {'name': 'statement0',
             'conditions': {'match-prefix-set': {'prefix-set': ps0['prefix-set-name']}},
             'actions': {'route-disposition': 'reject-route'}}
```

### 1.6 传播范围与双向一致性

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 出方向条数 == 入方向条数 | `len(src.adj_out(dst)) == len(dst.adj_in(src)) == count` | `route_reflector_test.py:34-36` |
| 按 AFI/SAFI 分别计数 | 同一对邻居分别对 `rtc`、`ipv4-l3vpn` 断言 | `route_reflector_test.py:247-254` |
| 哪些邻居收到、哪些没收到 | 逐条 `assertTrue(p in paths)` / `assertFalse(p in paths)` | `route_reflector_test.py:109-115` |
| 路由服务器全局 RIB 必须为空 | `len(get_global_rib()) == 0` | `route_server_test.py:135-138` |

```python
# route_reflector_test.py:34-41
def assert_adv_count(self, src, dst, rf, count):
    self.assertEqual(count, len(src.get_adj_rib_out(dst, rf=rf)))
    self.assertEqual(count, len(dst.get_adj_rib_in(src, rf=rf)))

def assert_upd_count(self, src, dst, sent, received):
    messages = src.get_neighbor(dst)['state']['messages']
    self.assertEqual(messages['sent'].get('update', 0), sent)
    self.assertEqual(messages['received'].get('update', 0), received)
```

### 1.7 计数器（前缀数 / 消息数）

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 某邻居收到的前缀数 | 遍历 `afi_safis[*]['state']['received']` 求和 == 1 | `aspath_test.py:103-112` |
| 被策略接受的前缀数 | 同上，`accepted` 求和 == 1 / == 0 | `aspath_test.py:87-88`、`:109-110` |
| UPDATE 报文收发数 | `messages['sent'|'received']['update'] == N` | `route_reflector_test.py:38-41` |

```python
# aspath_test.py:96-112
def f():
    r = self.g2.get_neighbor(self.q1)
    received = 0
    accepted = 0
    for afisafi in r['afi_safis']:
        s = afisafi.get('state')
        received += s.get('received')
        accepted += s.get('accepted')
    self.assertEqual(received, 1)
    self.assertEqual(accepted, 1)

assert_several_times(f)
```

### 1.8 路径选择 / 多路径 / add-path

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 安装的路径条数 | `len(rib[0]["paths"]) == self.INSTALLED_PATHS` | `addpath_test.py:142-145` |
| 发送上限后剩几条 | `len(rib[0]["paths"]) == self.SEND_MAX` | `addpath_test.py:161-162` |
| 未被 send-max 过滤 | `assertFalse(path.get("send-max-filtered", False))` | `addpath_test.py:122` |
| path-id 维度 | 同一前缀多条 path，`identifier` 区分 | `addpath_test.py:179`、`:284` |
| 出方向条数 | `len(adj_out[0]["paths"]) == 1` | `addpath_test.py:168-169` |

### 1.9 特殊协议状态

| 场景 | 检查项 | 通过判据 | 出处 |
|---|---|---|---|
| Graceful Restart | 重启后旧路由被标记 stale | `assertTrue(p['stale'])` | `graceful_restart_test.py:81`、`:88` |
| Graceful Restart | 对端重新宣告后 stale 清除 | `assertFalse(p.get('stale', False))` | `graceful_restart_test.py:111`、`:118` |
| Graceful Restart | 未重新宣告的路由被删除 | `len(g2.get_global_rib('10.10.10.0/24')) == 0` | `graceful_restart_test.py:108` |
| Graceful Restart | adj-rib-in 同步清理 | `len(g2.get_adj_rib_in(g1, ...)) == 0` | `graceful_restart_test.py:116` |

```python
# graceful_restart_test.py:77-88
self.assertEqual(len(g2.get_global_rib('10.10.20.0/24')), 1)
self.assertEqual(len(g2.get_global_rib('10.10.10.0/24')), 1)
for p in ...:
    self.assertTrue(p['stale'])
self.assertEqual(len(g2.get_adj_rib_in(g1, '10.10.20.0/24')), 1)
```

### 1.10 畸形输入

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 会话不因畸形属性断开 | 连续 5 秒 `BGP_FSM_ESTABLISHED` | `bgp_malformed_msg_handling_test.py:62-67` |
| 畸形属性被丢弃 | 遍历 `attrs`，`assertFalse(d['type'] == 7)` | `bgp_malformed_msg_handling_test.py:74-75` |
| 路由仍被接受（属性丢弃型） | `len(routes) == 1` | `bgp_malformed_msg_handling_test.py:70-71` |
| 按 treat-as-withdraw 处理 | RIB 里只剩正常那条前缀 | `bgp_malformed_msg_handling_test.py:96-99` |
| 畸形路由不进 RIB | 9 处 `assert len(g1.get_global_rib()) == 0` | `route_server_malformed_test.py:99-446` |

```python
# bgp_malformed_msg_handling_test.py:58-76
# Malformed attribute 'AGGREGATOR' should be discard, but the session should not be disconnected.
self.e1.add_route('10.0.0.0/24', attribute='0x07 0xc0 0x0000006400')

for _ in range(5):
    state = self.g1.get_neighbor_state(self.e1)
    self.assertTrue(BGP_FSM_ESTABLISHED, state)
    time.sleep(1)

dests = self.g1.get_global_rib()
self.assertEqual(len(dests), 1)
routes = dests[0]['paths']
self.assertEqual(len(routes), 1)
for d in routes[0]['attrs']:
    self.assertFalse(d['type'] == 7)
```

### 1.11 缺陷注入手法（ExaBGP 原始属性）

ExaBGP 容器支持直接塞裸十六进制属性，这是他们制造"畸形/异常属性"的唯一手段：

```python
# test/lib/exabgp.py:177
def add_route(self, route, rf='ipv4', attribute=None, aspath=None,
              community=None, med=None, extendedcommunity=None,
              nexthop=None, matchs=None, thens=None,
              local_pref=None, identifier=None, reload_config=False):
```

```python
self.e1.add_route('10.0.0.0/24', attribute='0x07 0xc0 0x0000006400')
```

---

## 2. 断言手法（按强度从弱到强）

| 手法 | 形式 | 典型代码 |
|---|---|---|
| 存在性 | `in` / `len(...) == N` | `self.assertTrue(route in global_rib)` |
| 精确值 | `==` | `self.assertEqual(path['nexthop'], local_addr)` |
| 双向一致 | 两端各查一次 | `assert_adv_count`：src 的 adj-out == dst 的 adj-in |
| 计数器 | 求和后比对 | `received` / `accepted` / `messages['update']` |
| 状态标记 | 布尔字段 | `assertTrue(p['stale'])` |
| 稳定性 | 先 sleep 再断言 | `time.sleep(3)` 后仍为 0 |
| 轮询收敛 | 重试直到满足 | `wait_for` / `assert_several_times` |

---

## 3. 断言对象的完整清单（这些测试里出现过的）

| 断言对象 | 取数接口 | 出处 |
|---|---|---|
| 邻居状态 | `get_neighbor_state(peer)` → `state.session_state` | `test/lib/gobgp.py:307` |
| 全局 RIB | `gobgp -j global rib <prefix> -a <rf>` | `test/lib/gobgp.py:252` |
| 本地 RIB | `get_local_rib(peer, prefix)` | `test/lib/gobgp.py:246` |
| Adj-RIB-In | `gobgp -j neighbor <peer> adj-in` | `test/lib/gobgp.py:279-297` |
| Adj-RIB-Out | `gobgp -j neighbor <peer> adj-out` | `test/lib/gobgp.py:279-300` |
| 邻居消息计数 | `get_neighbor(peer)['state']['messages']` | `test/lib/gobgp.py:303-307` |
| 邻居前缀计数 | `get_neighbor(peer)['afi_safis'][*]['state']` | `aspath_test.py:96-112` |
| 单条路径属性 | `extract_path_attribute(path, type)` | `test/lib/gobgp.py:50` |

> 未在这些文件里出现的断言对象：内存/goroutine 增量、表容量上限、属性集合的规范化比较、
> 跨实现对比、同一路径在 adj-in / adj-out / global-rib 三处的属性一致性。
