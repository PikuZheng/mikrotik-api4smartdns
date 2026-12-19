# mikrotik-api4smartdns

一个 smartdns 的插件，用于将 smartdns 的解析结果通过 mikrotik 的 api 写入 RouterBOARD 设备的 /ip/firewall/address-list。
其中 list 对应 smartdns 的 group 名称（默认组不传），timeout 对应 ttl。  
list 条目增加可能比 dns 应答慢最多约 50ms。为了保证性能，现在已经改为使用两个连接同时连接到 RouterBOARD，一个连接负责新增，另一个连接负责更新已有记录的 timeout。

注意：我不懂 C++ 也不懂 Rust，纯 AI 编程（当前是 Deepseek-V4-Pro），发现 BUG 需要你自己修，增删功能也需要你自己改。

### 使用

编译：
```
cargo build  --release --target=rust的编译目标架构
```

smartdns 配置文件：
```
plugin 指向文件libmikrotik_api.so
mikrotik-api.address mikrotik的ip和端口号，例如192.168.1.96:8728
mikrotik-api.username 具有api，read，write权限的用户的用户名
mikrotik-api.password 上面用户对应的密码
mikrotik-api.ssl 是否使用api-ssl连接，填yes或no
```

另有 multi-thread 分支使用最多4个连接同时读写，但每个连接不区分新增还是更新，配置可以参阅对应分支的 README。
