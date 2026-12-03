"""Local SOCKS5-to-CONNECT adapter; forwards only HTTPS via indexed node bridges."""
import asyncio, ipaddress, json, os, struct
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP'])
manifest=json.loads((root/'bridge-manifest.json').read_text())

async def serve(reader,writer,row):
    index=row['index']; upstream=None
    try:
        ver,n=await reader.readexactly(2)
        methods=await reader.readexactly(n)
        if ver!=5 or 0 not in methods: return
        writer.write(b'\x05\x00');await writer.drain()
        ver,cmd,zero,atyp=await reader.readexactly(4)
        if ver!=5 or cmd!=1 or zero!=0: return
        if atyp==3:
            size=(await reader.readexactly(1))[0]
            host=(await reader.readexactly(size)).decode('ascii')
        elif atyp==1: host=str(ipaddress.ip_address(await reader.readexactly(4)))
        elif atyp==4: host=str(ipaddress.ip_address(await reader.readexactly(16)))
        else: return
        port=struct.unpack('!H',await reader.readexactly(2))[0]
        suffixes=('google.com','googleapis.com','gstatic.com','googleusercontent.com','ggpht.com','youtube.com','netflix.com','openai.com')
        if port!=443 or not any(host.lower()==s or host.lower().endswith('.'+s) for s in suffixes):
            print(f'node={index} target_denied',flush=True);return
        host=host.lower(); addr=row['address'].rsplit(':',1)
        upstream,uw=await asyncio.wait_for(asyncio.open_connection(addr[0],int(addr[1])),10)
        uw.write(f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n'.encode());await uw.drain()
        head=await asyncio.wait_for(upstream.readuntil(b'\r\n\r\n'),15)
        if not head.startswith(b'HTTP/1.1 200 '):
            writer.write(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00'); await writer.drain();return
        writer.write(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00');await writer.drain()
        print(f'node={index} target={host} connect=ok',flush=True)
        async def copy(src,dst):
            try:
                while chunk:=await src.read(65536):
                    dst.write(chunk);await dst.drain()
            except (ConnectionError,asyncio.CancelledError): pass
            finally:
                try: dst.close()
                except Exception: pass
        await asyncio.gather(copy(reader,uw),copy(upstream,writer))
    except (Exception,asyncio.CancelledError) as exc:
        print(f'node={index} socks_error={type(exc).__name__}',flush=True)
    finally:
        writer.close()
        if upstream is not None:
            try: uw.close()
            except Exception: pass

async def main():
    servers=[]; rows=[]
    for row in manifest:
        row=dict(row)
        if row.get('address'):
            server=await asyncio.start_server(lambda r,w,row=row:serve(r,w,row),'127.0.0.1',0)
            row['socks_port']=server.sockets[0].getsockname()[1];servers.append(server)
        rows.append(row)
    p=root/'socks-manifest.json';p.write_text(json.dumps(rows,ensure_ascii=False),encoding='utf8')
    print(f'listening nodes={len(servers)}',flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
