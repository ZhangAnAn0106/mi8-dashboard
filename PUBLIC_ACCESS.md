# 面板公开访问（域名 0106.us.ci）

小米8 监控面板从 v1.7.0 起同时监听 IPv4 和 IPv6（双栈），并支持密码保护。
v1.8.0 起登录改成面板自己的登录页（不再是浏览器自带的密码框）。
按下面顺序做完，面板就能在外面用域名打开了。

## 前提：域名解析

在 Cloudflare 里给 `0106.us.ci` 加一条 AAAA 记录，指向小米8当前的
IPv6 地址（面板页眉的“小米8时间”旁边看不到地址，在小米8 Termux 里
跑 `ip -6 addr show wlan0` 能看到；也可以直接用面板显示的地址）。
注意：电信 IPv6 前缀会变，地址变了要更新这条记录（和现有的
`dns.1006.ccwu.cc` / `adg.1006.ccwu.cc` 的 DDNS 一样，最好也接进
DDNS 脚本自动更新）。

## 第一步：设密码（必须先做，再公开）

面板能改家里网关（加删节点、重启网关），没有密码就公开到外网，
谁都能打开乱动。**先设密码，再把域名指过来。**

在小米8 Termux 里跑下面这条命令，把 `你的密码` 换成你自己的密码
（自己想一个，别人猜不到的；密码只存在小米8这一个文件里）：

```
printf '%s' '你的密码' > ~/mi8-dashboard/.panel-password && chmod 600 ~/mi8-dashboard/.panel-password
```

说明：

- 密码文件在 `~/mi8-dashboard/.panel-password`，权限 600（只有小米8
  本机能读）。
- 密码只在面板启动时读一次：第一次设密码、以及用命令行改密码，
  都要重启面板才生效。在面板里点“改密码”则立即生效，不用重启
  （见下面“在面板里改密码”一节）。
- 不要把密码发给任何人，也不要把这个文件发到别处。

## 第二步：重启面板

```
pkill -f "mi8-dashboard/server.py"
```

```
python3 ~/mi8-dashboard/server.py
```

启动时看到 `Panel password protection enabled` 就是密码生效了；
看到 `WARNING: no .panel-password found` 说明密码文件没建好，
面板是公开无密码状态，不要把域名指过来。

## 第三步：访问

- 家里局域网：`http://192.168.5.200:8080`
- Tailscale：`http://100.118.16.100:8080`
  或 `http://mix-2s.tailc8fafd.ts.net:8080`
- 外网域名：`http://0106.us.ci:8080`

第一次打开会进到面板自己的登录页，输入你设的密码点“登录”就能进。
登录后浏览器会记住一个会话（关掉浏览器或重启面板后要重新登录）。
面板右上角有“退出登录”按钮，点了就退回登录页。

## 改密码 / 取消密码

改密码：重新写一遍密码文件，再重启面板：

```
printf '%s' '新密码' > ~/mi8-dashboard/.panel-password && chmod 600 ~/mi8-dashboard/.panel-password
```

```
pkill -f "mi8-dashboard/server.py"
```

```
python3 ~/mi8-dashboard/server.py
```

取消密码保护（面板恢复无密码状态）：删掉密码文件，再重启面板：

```
rm ~/mi8-dashboard/.panel-password
```

```
pkill -f "mi8-dashboard/server.py"
```

```
python3 ~/mi8-dashboard/server.py
```

## 在面板里改密码（不用命令行）

v1.7.1 起，面板最上面有一张“面板密码”卡片：输两次新密码，
点“改密码”就行。

- 改完立即生效，不用重启面板；旧密码马上失效，新密码存在
  `.panel-password` 里，重启面板后还在；你现在这次登录不受影响，
  不用重新登录，下次登录才用新密码。
- 如果面板还没设过密码（无密码状态），这张卡片也可以用来设
  第一个密码。
- 命令行改密码（上面“改密码 / 取消密码”一节）仍然能用，但要
  重启面板才生效。

## 安全提醒

- 面板没有 HTTPS，密码在网上传输是明文的。不要把域名发到公开场合，
  只给你自己用。
- 局域网、Tailscale 和公网域名走的是同一个服务，密码处处都生效，
  没有“局域网免密码”的例外。
- 面板更新（点“在线更新”）只换 `server.py` 和 `index.html`，
  不会动 `.panel-password`，更新后密码还在。
