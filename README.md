https://github.com/patterniha/Xray-core/pull/7


    "sockopt": { "dialMode": "Decoy222.domain.com" }


    Decoy222.[strict.][dns.][hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<name or hex>

name = domain

strict = close connection if sth goes wrong

dns = resolves the address and connects to that ip (in case its (ip , sni ) pair )



method = what it sees (default hello)

    hello (clienthello): a separate ClientHello for the given sni

    swap (fullhello): your own ClientHello, whole, with the sni replaced


    get: GET /  (before tls )  

    post : POST /api  


    embed [experimental] :  messing around with Private use TLS extension IDs


    hex  = dont worry about it lol 

drop = how the decoy dies before the server (default: measured)

    nothing   measures the hops to the server and uses hop - 2 as ttl. if no ttl can work it tries ipopt (inoop), and if that can't work either, md5 when the kernel has it. what reached the server once is not tried on that server again. for embed it is ttl 1
    1..255    that ttl
    
    ipopt     adds noop ip options, paths that drop packets with options drop the decoy. ipv4 only, not with embed
    
    md5       a tcp md5 signature the server rejects. the kernel needs to support it, not with embed

examples

    Decoy222.hcaptcha.com (Decoy222.auto.hcaptcha.com)
    Decoy222.get.chess.com



to check a dialMode from the terminal:

    xray tls decoy [-addr <ip:port>] <dialMode>
    xray tls decoy -hex <text>

    (hex format)


    $ xray tls decoy -addr 1.1.1.1:443 Decoy222.post.chess.com
    dialMode: valid
    strict: false
    method: post
    drop: auto
    decoy name: chess.com
    hop: 13
    auto ttl: 11
