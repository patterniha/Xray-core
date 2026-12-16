https://github.com/patterniha/Xray-core/pull/7


    "sockopt": { "dialMode": "Decoy222.chess.com" }


    Decoy222.[strict.][dns.][hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<name or hex>

name = white sni. only the name is needed, the rest is optional.

strict = if the decoy can't be sent, close the connection. without it the data goes out unchanged and you get a warning in the log.

dns = connect to an address of the white sni itself, not to the address in your config. some filters (seen in iran, 2026-12-15) only count a white sni on that site's own addresses. it works when those addresses also serve your site, like any two sites behind cloudflare. it uses xray's dns, then the system resolver. if the lookup fails it connects to your address and warns, with strict it closes. without dns you get a warning in the log when the address is not one of the white sni's. not with hex.

method = what the censor sees first (default hello)

    hello (clienthello)   a separate fresh ClientHello for the white sni
    swap (fullhello)      your own ClientHello, whole, with the sni replaced
    hex                   any bytes you want as the decoy (an ssh banner, a sip line), written as hex where the name goes, with or without 0x. must be longer than 5 bytes and shorter than your ClientHello
    get                   GET / with Host: white sni
    post                  POST /api with Host: white sni
    embed                 [experimental] no kernel swap. your ClientHello is cut at the sni and the first part goes out with a low ttl. needs tls or reality with a utls fingerprint

drop = how the decoy dies before the server (default: measured)

    nothing   measures the hops to the server and uses hop - 2 as ttl. if no ttl can work it tries ipopt (ipv4), and if that can't work either, md5 when the kernel has it. what reached the server once is not tried on that server again. for embed it is ttl 1
    1..255    that ttl
    ipopt     adds noop ip options, paths that drop packets with options drop the decoy. ipv4 only, not with embed
    md5       a tcp md5 signature the server rejects. the kernel needs to support it, not with embed

examples

    Decoy222.chess.com
    Decoy222.get.chess.com
    Decoy222.swap.17.chess.com
    Decoy222.strict.swap.md5.chess.com
    Decoy222.dns.chess.com
    Decoy222.strict.dns.get.chess.com
    Decoy222.embed.chess.com
    Decoy222.embed.3.chess.com
    Decoy222.hex.17.474554202f20
    Decoy222.hex.0x5353482d322e302d4f70656e5353485f392e360d0a      (SSH-2.0-OpenSSH_9.6)

if the white sni itself starts with one of the words above or with a number, put auto. before it: Decoy222.auto.get.example.com

the old words clienthello and fullhello still work, also auto in the drop place. auto-ipopt is gone, auto does the same. hellostart and hostname are gone, they stopped working on the lines we test on.

linux and android, no root. needs kernel 4.17 or newer (any phone sold with android 12 or later has it). on 4.14 and older it works on some phones and not on others, it depends on the wifi or modem driver, so just try it. embed also runs on other systems. can't be used together with oob or ttl, tcpFastOpen, tcpMptcp, or a finalmask that splits the ClientHello.


to check a dialMode from the terminal:

    xray tls decoy [-addr <ip:port>] <dialMode>
    xray tls decoy -hex <text>

it prints what the string means, or the error. with -addr it also connects to that server and prints the hop count and the ttl it would use.
with -hex it turns a text into the hex dialMode, \r \n \t \xHH work:

    $ xray tls decoy -hex 'SSH-2.0-OpenSSH_9.6\r\n'
    Decoy222.hex.0x5353482d322e302d4f70656e5353485f392e360d0a

    $ xray tls decoy -addr 1.1.1.1:443 Decoy222.post.chess.com
    dialMode: valid
    strict: false
    method: post
    drop: auto
    decoy name: chess.com
    hop: 13
    auto ttl: 11
