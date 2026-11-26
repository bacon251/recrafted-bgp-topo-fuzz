# FRR BGP 测试断言约束清单（v10.7.1）

> 来源：`frr_10.7.1.orig.tar.xz`（Debian 源包，与上游 10.7.1 同源）。
> 每条给出：检查项 → 通过判据 → 实际代码（文件:行号）。

---

## 0. 测试底盘

### 0.1 三层结构

| 层 | 位置 | 规模 | 测什么 |
|---|---|---|---|
| C 单元测试 | `tests/bgpd/*.c` + `test_*.py` | 8 个程序：aspath / community / ecommunity / capability / mp_attr / peer_attr / bgp_table | 编解码、数据结构 |
| 场景测试（topotest） | `tests/topotests/bgp_*/` | **275 个目录** | 真机多节点（mininet + 真实内核） |
| 共享验证库 | `tests/topotests/lib/bgp.py` | ~5500 行、30 个 `verify_*` | 可复用的语义断言 |

**最关键的结构差异**：GoBGP 的断言散在各个测试文件里；FRR 把断言抽成了 `lib/bgp.py` 里的验证 API，测试只负责"搭拓扑 + 调 API"。

### 0.2 断言原语

```python
# tests/topotests/lib/topotest.py:389
def json_cmp(output, expected, exact=False):
    """
    Returns 'None' when all JSON Object keys and all Array elements of expected
    have a match in output, i.e., when expected is a "subset" of output without
    honoring any order. ...

    * 'exact' True  → 完全相等（含数组顺序）
    * 'None' 作为值 → 检查该 key 不存在
    * '*'    作为值 → 只检查存在，不校验值
    * '__ordered__' → 要求数组有序
    """
```

```python
# tests/topotests/lib/topotest.py:443
def run_and_expect(func, what, count=20, wait=3):
    """
    Run `func` and compare the result with `what`. Do it for `count` times
    waiting `wait` seconds between tries. By default 20 次 × 3 秒。
    """
    # 内部还有最小值保护：minimum_count = 20, minimum_wait = 3,
    # minimum_wait_time = 15 秒
```

**"通过"的定义**：`run_and_expect` 返回 `(True, None)` 即期望；测试里统一写成

```python
_, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
assert result is None, "Cannot see BGP community aliases at r1"
```

### 0.3 `verify_*` 的使用频次（说明它是测试的中心）

| 函数 | 调用次数（`bgp_*/test_*.py`） | 作用 |
|---|---|---|
| `verify_rib` | 780 | 通用 RIB 断言 |
| `verify_bgp_rib` | 604 | BGP RIB 断言 |
| `verify_bgp_convergence` | 364 | 邻居收敛 |
| `verify_fib_routes` | 130 | FIB 断言 |
| `verify_graceful_restart` | 123 | GR |
| `verify_rib_default_route` | 81 | 默认路由 |
| `verify_bgp_community` | 55 | community 值 |
| `verify_bgp_attributes` | 45 | route-map set 的属性 |

### 0.4 正/负断言成对

`verify_*` 系列都有 `expected=True/False` 参数。**47 个 bgp 测试文件使用 `expected=False`** 来断言"不该出现"：

```python
# bgp_as_allow_in/test_bgp_as_allow_in.py:217
verify_rib(tgen, "ipv4", dut, static_route_ipv4, protocol="bgp", expected=False)
```

### 0.5 进程健康检查

```python
# tests/topotests/lib/common_config.py:428
def check_router_status(tgen):
    """Check if all daemons are running for all routers in topology"""
    for _, rnode in tgen.routers().items():
        result = rnode.check_router_running()
        if result != "":
            ...
```

---

## 1. 按操作归类的断言清单

### 1.1 会话 / 收敛

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 所有邻居 Established | `show bgp vrf all summary json` 中邻居 state | `lib/bgp.py:1356` |
| BGP 进程在跑 | summary json 非空 | 同上 |
| 配置后的收敛 | 反复轮询直到 summary 满足 | `run_and_expect` |
| 守护进程状态 | 每个 router 的 daemon 都在运行 | `common_config.py:428` |

```python
# lib/bgp.py:1356  verify_bgp_convergence 开头
def verify_bgp_convergence(tgen, topo=None, dut=None, expected=True, addr_type=None):
    """
    API will verify if BGP is converged with in the given time frame.
    Running "show bgp summary json" command and verify bgp neighbor state is established,
    """
    ...
    show_bgp_json = run_frr_cmd(rnode, "show bgp vrf all summary json", isjson=True)
    if not bool(show_bgp_json):
        errormsg = "BGP is not running"
        return errormsg
```

```python
# bgp_large_community/test_bgp_large_community_topo_1.py:146-147
bgp_convergence = verify_bgp_convergence(tgen, topo)
assert bgp_convergence is True, "setup_module :Failed ..."
```

### 1.2 增加路由

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 前缀出现在 BGP RIB | `json_cmp(show bgp ... json, expected)` 返回 None | `bgp_community_alias/test_bgp-community-alias.py:92-96` |
| 前缀及其属性子集匹配 | expected 是 output 的子集（不要求顺序） | `lib/topotest.py:389` |
| RIB 内容整体比对 | `verify_rib` / `verify_bgp_rib` | `lib/bgp.py:2869` |

```python
# bgp_community_alias/test_bgp-community-alias.py:80-96
def _bgp_converge(router):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    expected = {
        "routes": {
            "172.16.16.2/32": [{
                "tag": 100,
                "communities": "65002:1 community-r2-2",
                "largeCommunities": "",
            }],
        }
    }
    return topotest.json_cmp(output, expected)

test_func = functools.partial(_bgp_converge, router)
_, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
assert result is None, "Cannot see BGP community aliases at r1"
```

### 1.3 撤销路由

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 撤销后聚合路由消失 | `run_and_expect(...)` 返回 None | `bgp_aggregate_nested/test_bgp_aggregate_nested.py:230-252` |
| 撤销后前缀不在 RIB | `verify_rib(..., expected=False)` | 见 0.4 |
| 撤销后计数归零 | 断言 expected 中对应计数 | 同上 |

```python
# bgp_aggregate_nested/test_bgp_aggregate_nested.py:236-252
r2.vtysh_cmd(
    "configure terminal\n"
    "router bgp 65002\n"
    "no network 10.1.1.0/24\n"
    "no network 10.1.2.0/24\n"
)
...
assert result is None, "inner aggregate 10.1.0.0/16 still present after /24s withdrawn"
```

### 1.4 路由属性

| 属性 | 检查项 | 通过判据 | 出处 |
|---|---|---|---|
| route-map set 的任意属性 | 按 `input_dict` 里的 criteria 逐项比对 | 与 `show bgp <prefix> json` 的 path 字段相等 | `lib/bgp.py:2395` |
| community / large-community | 字符串相等 | `paths[i][criteria]["string"] == 期望值` | `lib/bgp.py:1555` |
| 最佳路径按属性 | as-path / local-pref / med / weight / origin | 选中路径的邻居符合预期 | `lib/bgp.py:2539` |
| AS_PATH 编解码 | C 单测内 OK/failed | `tests/bgpd/test_aspath.py` | 包装 `./test_aspath` |

```python
# lib/bgp.py:2395  verify_bgp_attributes（主体结构）
show_bgp_json = run_frr_cmd(rnode, cmd, isjson=True)   # "show bgp ipv4 <prefix> json"
for rmap_router in input_dict.keys():
    for rmap, values in input_dict[rmap_router]["route_maps"].items():
        for rmap_dict in dict_to_test:
            for criteria in rmap_dict["set"].keys():
                for path in show_bgp_json["paths"]:
                    ...
                    return errormsg   # 不一致
return True
```

```python
# lib/bgp.py:1555  verify_bgp_community（比对字符串）
if input_dict is not None:
    for criteria, comm_val in input_dict.items():
        show_val = show_bgp_json["paths"][i][criteria]["string"]
        if comm_val == show_val:
            logger.info("... found expected value: %s", comm_val)
        else:
            errormsg = "... expected value: {} but found: {}".format(comm_val, show_val)
            return errormsg
```

```python
# lib/bgp.py:2539
def verify_best_path_as_per_bgp_attribute(tgen, addr_type, router, input_dict, attribute, expected=True):
    """
    API is to verify best path according to BGP attributes for given routes.
    "show bgp ipv4/6 json" command will be run and verify best path according
    to shortest as-path, highest local-preference and med, lowest weight and
    route origin IGP>EGP>INCOMPLETE.
    """
```

```python
# tests/bgpd/test_aspath.py:8-13  C 单测的包装方式
class TestAspath(frrtest.TestMultiOut):
    program = "./test_aspath"
    def _parsertest(self, line): ...
    def _attrtest(self, line): ...
```

### 1.5 路由过滤 / 策略

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 被过滤的前缀不在 RIB | `verify_rib(..., expected=False)` | 47 个文件使用 |
| 策略生效后 RIB 内容 | `verify_rib` / `verify_bgp_rib` | `lib/bgp.py:2869` |
| 策略设置的属性 | `verify_bgp_attributes` | `lib/bgp.py:2395` |

> 注意：FRR 的策略测试是**结果断言**（RIB 里有/没有），不是对策略对象本身的断言；
> 也没有"策略是否被正确解析成对象"的检查（那部分靠 C 单测和 CLI 输出间接覆盖）。

### 1.6 传播方向

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| DUT 发给某邻居的路由 | `show ip bgp neighbor <ip> advertised-routes json` 与期望比对 | `lib/bgp.py:5387` |
| DUT 从某邻居收到的路由 | `show ip bgp neighbor <ip> received-routes json` | `lib/bgp.py:5523` |

```python
# lib/bgp.py:5387
def verify_bgp_advertised_routes_from_neighbor(tgen, topo, dut, peer, expected_routes):
    """
    APi is verifies the the routes that are advertised from dut to peer
    command used :
    "sh ip bgp neighbor <x.x.x.x> advertised-routes" and
    "sh ip bgp ipv6 unicast neighbor<x::x> advertised-routes"
    """
```

### 1.7 路径选择

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 按属性选最优 | 选中的路径来源符合属性规则 | `lib/bgp.py:2539` |
| 按 admin distance 选路 | 同上 | `lib/bgp.py:2745` |
| BGP bestpath 参数 | `verify_bgp_bestpath` | `lib/bgp.py:4698` |

### 1.8 Graceful Restart

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| R-bit / F-bit 标志 | 邻居能力字段 | `lib/bgp.py:3500`、`:3784` |
| EOR（End-of-RIB） | 收到 EOR 标记 | `lib/bgp.py:3620` |
| stale 路径保留与清理 | 重启后 stale 存在，重新宣告后清除 | `lib/bgp.py:3178` |
| GR 定时器 | 配置值 | `lib/bgp.py:3929` |
| 按地址族的 GR | `verify_gr_address_family` | `lib/bgp.py:4056` |

### 1.9 非法 / 畸形输入

| 检查项 | 通过判据 | 出处 |
|---|---|---|
| 非法 next-hop | RIB 不收录 | `bgp_invalid_nexthop/` |
| 超限前缀的非法 UPDATE | `verify_rib(..., expected=False)` | `bgp_maximum_prefix_invalid_update/` |
| 非法 multipath 前缀 | 同上 | `bgp_mpath_invalid_prefix/` |

> 发布包内**没有 BGP 的 fuzz 目标**：`tests/` 里只有 `test_fuzz_isis_tlv.c` 和 `fuzz_zlog.c`，
> BGP 侧只有 `doc/developer/fuzzing.rst` 的方法论文档。

### 1.10 前缀上限

`bgp_maximum_prefix_*` 系列：达到上限后断言新前缀不进入 RIB（`expected=False`），会话不断开/按配置断开。

---

## 2. 断言手法（按表达力）

| 手法 | 实现 | 说明 |
|---|---|---|
| 子集匹配 | `json_cmp(output, expected)` | expected 是 output 的子集，忽略顺序 |
| 精确匹配 | `json_cmp(..., exact=True)` | 含数组顺序 |
| 断言键不存在 | expected 中置 `None` | `"key": None` |
| 只查存在 | expected 中置 `'*'` | 不校验值 |
| 强制顺序 | 数组首元素 `'__ordered__'` | |
| 重试收敛 | `run_and_expect(func, None, count, wait)` | 最小 20×3s |
| 正/负断言 | `verify_*(..., expected=True/False)` | 47 个文件用 False |
| 进程健康 | `check_router_status(tgen)` | daemon 是否在跑 |

---

## 3. 断言对象清单

| 对象 | 取数命令 | 出处 |
|---|---|---|
| 邻居状态汇总 | `show bgp vrf all summary json` | `lib/bgp.py:1356` |
| 单前缀详情 | `show bgp ipv4 <prefix> json` | `lib/bgp.py:2395` |
| BGP RIB | `show bgp ipv4 unicast json` | 多数测试 |
| FIB | `show ip route json` | `verify_fib_routes` |
| 发给他人的路由 | `show ip bgp neighbor <ip> advertised-routes json` | `lib/bgp.py:5387` |
| 从他人收到的路由 | `show ip bgp neighbor <ip> received-routes json` | `lib/bgp.py:5523` |
| GR 标志/定时器/EOR | neighbor 能力与状态字段 | `lib/bgp.py:3178-4056` |
| C 单测结果 | 运行 `tests/bgpd/test_*` 二进制，解析 OK/failed | `tests/bgpd/test_aspath.py` |

---

## 4. 与 GoBGP 的结构性差异

| 维度 | GoBGP | FRR |
|---|---|---|
| 测试数量 | 33 个场景文件 | 275 个 BGP topotest 目录 |
| 断言组织 | 散在测试内 | 集中在 `lib/bgp.py` 的 30 个 `verify_*` |
| 匹配器 | `assertEqual` / 子集手写 | `json_cmp`：子集/通配/缺键/顺序 |
| 负断言 | 少（个别 `assertFalse`） | `expected=False`，47 个文件 |
| 属性断言 | 按类型取字段比 `value` | 字符串比对 + route-map set 逐项 |
| 传播断言 | `adj-in` / `adj-out` | `advertised-routes` / `received-routes` |
| 路径选择 | 只查条数 | 有按属性的 best-path 验证 |
| 畸形输入 | ExaBGP 裸十六进制 | 主要靠非法 next-hop / 超限 / C 单测 |
| fuzz | 仅 community 匹配 | 无 BGP fuzz（只有 ISIS/zlog） |
