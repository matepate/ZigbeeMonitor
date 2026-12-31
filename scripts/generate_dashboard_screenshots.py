#!/usr/bin/env python3
"""Render documentation screenshots of the actual dashboard with synthetic traffic.

Requires the frontend production build, Playwright and a Chromium executable.
Never reads the real data/ or config/ files. Uses a disposable DB and local server.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import random
import socket
import sqlite3
import sys
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.analyzer import DeviceResolver, StatsStore, normalize_packet
from backend.api import create_app
from backend.alerts import DEFAULT_CONFIG
from backend.retention import DEFAULT as RETENTION_DEFAULT


def seed(directory: Path):
    mapping=directory/"demo-devices.tsv"
    networks=[
        ("00124b0000000001",0x1a62,[(0,"Coordinator [zigbee.0]","coordinator"),(0x1111,"Living room sensor [zigbee.0]","end_device"),(0x2222,"Hall repeater [zigbee.0]","router"),(0x3333,"Kitchen plug [zigbee.0]","router"),(0x4444,"Window sensor [zigbee.0]","end_device")]),
        ("00124b0000000002",0x1a63,[(0,"Coordinator [zigbee.2]","coordinator"),(0x1111,"Garden climate [zigbee.2]","end_device"),(0x2222,"Garage repeater [zigbee.2]","router"),(0x3333,"Patio light [zigbee.2]","router")]),
    ]
    mapping.write_text("".join(f"{e}\t{p:04x}\t{a:04x}\t{n}\n" for e,p,devices in networks for a,n,t in devices))
    Path(str(mapping)+".types.tsv").write_text("".join(f"{e}\t{p:04x}\t{a:04x}\t{t}\n" for e,p,devices in networks for a,n,t in devices))
    Path(str(mapping)+".power.tsv").write_text("".join(f"{e}\t{p:04x}\t{a:04x}\tbattery\n" for e,p,devices in networks for a,n,t in devices if t=="end_device"))
    metadata=[]
    demo_models={0x1a62:("LUMI","lumi.weather"),0x1a63:("IKEA of Sweden","TRADFRI remote control")}
    for e,p,devices in networks:
        for a,n,t in devices:
            if t=="end_device":
                manufacturer,model=demo_models[p]
                metadata.append({"extpanid":e,"pan_id":f"{p:04x}","nwk":f"{a:04x}",
                                 "ieee":f"00158d{p:04x}{a:06x}","name":n,"manufacturer":manufacturer,"model_id":model})
    Path(str(mapping)+".metadata.json").write_text(json.dumps({"schema_version":1,"devices":metadata}))
    policy=copy.deepcopy(RETENTION_DEFAULT);policy["enabled"]=True
    (directory/"retention.json").write_text(json.dumps(policy))
    pcap_dir=directory/"captures";pcap_dir.mkdir()
    # Sparse dummy file sizes for the documentation UI, never real captures.
    for i in range(3):
        with (pcap_dir/f"zigbee_20261229_12000{i}_ch11.pcap").open("wb") as file:
            file.truncate(24*1024*1024)
    db=directory/"demo.sqlite3"
    resolver=DeviceResolver(mapping)
    store=StatsStore(db,11,None,mapping,resolver,recover_abandoned=True,retention_settings=policy)
    rng=random.Random(384)
    now=time.time()
    start=int(now//30)*30-900
    store.db.execute("UPDATE capture_sessions SET started_at=?,activity_observed_since=? WHERE id=?",(start,start,store.session_id))
    frame=0

    def add(ts,pan,src,dst,msrc,mdst,dsn,extra=None,fcs=True,length=74):
        nonlocal frame
        frame+=1
        fields={"frame.number":frame,"frame.time_epoch":ts,"frame.len":length,"frame.cap_len":length,
            "frame.protocols":"wpan:zbee_nwk:zbee_aps:zbee_zcl",
            "wpan.dst_pan":pan,"wpan.src16":msrc,"wpan.dst16":mdst,"wpan.fcs_ok":fcs,
            "wpan.seq_no":dsn%256,"wpan.frame_type":1,"wpan.ack_request":True,"wpan.fcs":f"0x{dsn%65536:04x}",
            "wpan.lqi":max(0,min(255,155+(dsn%55)-22)),"zbee_nwk.src":src,"zbee_nwk.dst":dst,
            "zbee_nwk.frame_type":0,"zbee_nwk.security":True,"zbee_aps.type":0,"zbee_aps.cluster":0x0402,
            "zbee_zcl.type":0,"zbee_zcl.cmd.id":10,"zbee_zcl.attr.id":0,"zbee_nwk_zbee_sec_decryption_key":"demo"}
        fields.update(extra or {})
        packet=normalize_packet({"layers":fields},11)
        store.add(packet,resolver.resolve_packet(packet))

    # Sample history is synthetic and clearly documented as such.
    store.db.execute("UPDATE capture_sessions SET activity_observed_since=? WHERE id=?",(now-17*86400,store.session_id))
    for day in range(16,0,-1):
        for pan,base in ((0x1a62,29),(0x1a63,164)):
            add(now-day*86400,pan,0x1111,0,0x1111,0,8000+day,{"zbee_aps.cluster":1,
                "zbee_zcl.cmd.id":10,"zbee_zcl.dir":True,
                "zbee_zcl_general.power_config.attr.batt_percentage":base+day*2,
                "zbee_zcl_general.power_config.attr.batt_voltage":25 if pan==0x1a62 else 30})
    store.db.execute("UPDATE capture_sessions SET activity_observed_since=? WHERE id=?",(start,store.session_id))
    for bucket in range(31):
        begin=start+bucket*30
        available=min(29.5,now-begin-2)
        if available<=1: continue
        load=35+(bucket%7)*16+(50 if bucket%5==3 else 0)
        for net,pan,devices in networks:
            size=load if pan==0x1a62 else 48+(bucket%5)*10
            for j in range(size):
                ts=begin+available*(j+1)/(size+4)
                hop=0x2222 if (bucket//3)%2==0 else 0x3333
                if j%5==0: src,dst,msrc,mdst=0,0x1111,0,hop
                elif j%5==1: src,dst,msrc,mdst=0x1111,0,0x1111,hop
                elif j%5==2: src,dst,msrc,mdst=0x1111,0,hop,0
                elif j%5==3: src,dst,msrc,mdst=0x3333,0,0x3333,0
                else: src,dst,msrc,mdst=0,0x3333,0,0x3333
                seq=bucket*170+j+(pan-0x1a62)*30000
                cluster=0x0402 if src==0x1111 or dst==0x1111 else 0x0006
                extra={"zbee_aps.cluster":cluster,"zbee_zcl.cmd.id":0 if src==0 else 10}
                if src==0 and dst==0x1111:
                    extra.update({"zbee_nwk.relay.count":1,"zbee_nwk.relay":[hop]})
                length=60+(j%8)*8
                add(ts,pan,src,dst,msrc,mdst,seq,extra,length=length)
                if (pan==0x1a62 and j%max(2,9-bucket%7)==0) or (pan==0x1a63 and j%17==0):
                    add(ts+.025,pan,src,dst,msrc,mdst,seq,extra,length=length)
            # Directional neighbor reports and link status at regular intervals.
            for reporter in (0x2222,0x3333):
                value=45+bucket%4*10 if pan==0x1a62 and reporter==0x2222 else 195-bucket%5*7
                add(begin+available*.82,pan,reporter,0,reporter,0,bucket+reporter,
                    {"frame.protocols":"wpan:zbee_nwk:zbee_aps:zbee_zdp","zbee_aps.cluster":0x8031,
                     "zbee_zdp":{"zbee_zdp_zbee_zdp_status":"0","zbee_zdp_zbee_zdp_table_count":2,
                                 "zbee_zdp_zbee_zdp_addr":[0,0x1111],
                                 "zbee_zdp_zbee_zdp_extended_pan":[net,net],
                                 "zbee_zdp_zbee_zdp_table_entry_type":[0,2],
                                 "zbee_zdp_zbee_zdp_lqi":[215,value]}})
                add(begin+available*.92,pan,reporter,0xfffc,reporter,0xffff,bucket+reporter+1,
                    {"frame.protocols":"wpan:zbee_nwk","zbee_nwk.frame_type":1,
                     "zbee_nwk":{"zbee_nwk_zbee_nwk_cmd_id":"0x08",
                                 "zbee_nwk_zbee_nwk_cmd_link_count":2,
                                 "zbee_nwk_zbee_nwk_cmd_link_address":[0,0x1111],
                                 "zbee_nwk_zbee_nwk_cmd_link_incoming_cost":[2,6 if value<85 else 2],
                                 "zbee_nwk_zbee_nwk_cmd_link_outgoing_cost":[2,3]}})
        add(begin+available*.6,0x7d01,0x7777,0,0x7777,0,bucket,fcs=True)
        if bucket%4==0:
            add(begin+available*.7,0x1a62,0x2222,0,0x2222,0,bucket,fcs=False)
    for pan,pct,voltage in ((0x1a62,29,25),(0x1a63,164,30)):
        add(now-15,pan,0x1111,0,0x1111,0,7001,{"zbee_aps.cluster":1,"zbee_zcl.cmd.id":10,
            "zbee_zcl.dir":True,"zbee_zcl_general.power_config.attr.batt_percentage":pct,
            "zbee_zcl_general.power_config.attr.batt_voltage":voltage})
    store.flush()
    store.close()
    with sqlite3.connect(db) as con:
        con.execute("UPDATE capture_sessions SET ended_at=NULL,heartbeat_at=?",(time.time(),))
    cfg=copy.deepcopy(DEFAULT_CONFIG)
    cfg.update(raise_after=1,clear_after=2)
    cfg["device_monitoring"]["inactivity_hours"]=.1
    cfg["thresholds"]["channel_airtime_pct"]=.3
    cfg["thresholds"]["network_retry_pct"]=8
    cfg["thresholds"]["device_retry_pct"]=8
    alert_cfg=directory/"demo-alerts.json"
    alert_cfg.write_text(json.dumps(cfg))
    mqtt=directory/"demo-mqtt.json"
    mqtt.write_text('{"enabled":false}')
    return db,alert_cfg,mqtt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium",type=Path,help="Path to installed Chromium; omit for Playwright browser")
    parser.add_argument("--output",type=Path,default=ROOT/"docs/screenshots")
    parser.add_argument("--new-panels-only",action="store_true",help="Render only the new storage and device panels.")
    args=parser.parse_args()
    from playwright.sync_api import sync_playwright
    from starlette.staticfiles import StaticFiles
    import uvicorn
    if not (ROOT/"frontend/dist/index.html").exists():
        parser.error("Build frontend first: cd frontend && npm ci && npm run build")
    args.output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="zigbee-doc-demo-") as directory:
        db,alerts,mqtt=seed(Path(directory))
        app=create_app(db, alerts_config=alerts, mqtt_config=mqtt, same_origin=True,retention_config=Path(directory)/"retention.json")
        app.mount("/",StaticFiles(directory=ROOT/"frontend/dist",html=True),name="frontend")
        server=uvicorn.Server(uvicorn.Config(app,log_level="warning",access_log=False))
        sock=socket.socket()
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
        sock.listen()
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        deadline=time.monotonic()+15
        while not server.started and time.monotonic()<deadline: time.sleep(.05)
        if not server.started: raise RuntimeError("Demo API startup failed")
        try:
            with sync_playwright() as pw:
                options={"headless":True,"args":["--no-sandbox","--disable-dev-shm-usage","--disable-gpu","--single-process"]}
                if args.chromium: options["executable_path"]=str(args.chromium)
                browser=pw.chromium.launch(**options)
                page=browser.new_page(viewport={"width":1500,"height":1080},device_scale_factor=1,timezone_id="Europe/Vienna",locale="en-GB")
                errors=[]
                page.on("pageerror",lambda e: errors.append(str(e)))
                page.goto(f"http://127.0.0.1:{port}/",wait_until="networkidle",timeout=60000)
                page.locator("#network-health .health-network-card").first.wait_for(timeout=30000)
                page.locator("#routing-topology canvas").first.wait_for(timeout=30000)
                page.locator("#communication-graph canvas").first.wait_for(timeout=30000)
                page.locator("#network-alerts .alert-monitor-grid").wait_for()
                page.locator('select[aria-label="Health trend bucket"]').select_option("60")
                page.wait_for_timeout(1800)
                page.locator('select[aria-label="High airtime threshold"]').select_option("0.5")
                page.locator('select[aria-label="History device"]').select_option("00124b0000000001:1a62:1111")
                page.locator('#device-history .history-chart-card').first.wait_for(timeout=30000)
                page.locator('select[aria-label="Device"]').select_option("00124b0000000001:1a62:1111")
                page.locator('#device-messages .message-summary').wait_for(timeout=30000)
                page.wait_for_timeout(1200)
                def shot(locator,name):
                    locator.screenshot(path=str(args.output/f"{name}.png"),animations="disabled",timeout=30000)
                    print(name,flush=True)
                def panel(name):
                    return page.locator("section.panel").filter(has=page.get_by_role("heading",name=name,exact=True))
                def crop(start,end,container,name):
                    # Clip the actual browser pixels between DOM element
                    # boundaries, rather than producing a drawn mockup.
                    start.scroll_into_view_if_needed()
                    box=container.bounding_box()
                    a=start.bounding_box()
                    b=end.bounding_box()
                    scroll=page.evaluate("window.scrollY")
                    page.screenshot(path=str(args.output/f"{name}.png"), full_page=True,
                                    clip={"x":box["x"],"y":a["y"]+scroll,"width":box["width"],"height":max(1,b["y"]-a["y"]-4)},
                                    animations="disabled")
                    print(name,flush=True)
                crop(page.locator("header.topbar"),page.locator("#network-alerts"),page.locator("section.metrics"),"01-live-summary")
                page.locator("#storage-usage .monitor-card").first.wait_for(timeout=30000)
                page.locator("#device-monitoring .monitor-device-table tbody tr").first.wait_for(timeout=30000)
                shot(page.locator("#network-alerts"),"02-automatic-alerts")
                shot(page.locator("#storage-usage"),"17-storage-retention")
                shot(page.locator("#device-monitoring"),"18-battery-device-activity")
                # Verify the new panel's filters against known synthetic data.
                filters=page.locator('select[aria-label="Battery and activity filter"]')
                filters.select_option("low")
                page.locator("#device-monitoring tbody").get_by_text("Living room sensor [zigbee.0]",exact=True).wait_for(timeout=5000)
                assert page.locator("#device-monitoring tbody tr").count()==1
                filters.select_option("battery")
                assert page.locator("#device-monitoring tbody tr").count()==3
                page.locator('select[aria-label="Device activity coordinator"]').select_option("00124b0000000002:1a63")
                page.locator("#device-monitoring tbody").get_by_text("Garden climate [zigbee.2]",exact=True).wait_for(timeout=5000)
                assert page.locator("#device-monitoring tbody tr").count()==1
                filters.select_option("all")
                page.locator('select[aria-label="Device activity coordinator"]').select_option("all")
                page.locator("#device-monitoring tbody tr").filter(has_text="Living room sensor").get_by_role("button",name="Battery detail").click()
                page.locator(".monitor-detail .monitor-battery-chart").wait_for(timeout=10000)
                shot(page.locator(".monitor-detail"),"19-adaptive-battery-detail")
                page.locator(".monitor-detail").get_by_role("button",name="Close").click()
                # Capture historical patterns with the actual retained-fixture data.
                patterns=page.locator("#historical-traffic-patterns")
                patterns.locator(".pattern-matrix .pattern-cell").first.wait_for(timeout=30000)
                with page.expect_response(lambda r: "/api/traffic-patterns?" in r.url and "window_seconds=604800" in r.url and r.ok):
                    page.locator('select[aria-label="Traffic patterns time range"]').select_option("604800")
                patterns.locator(".pattern-matrix .pattern-cell").first.wait_for(timeout=30000)
                assert patterns.locator(".pattern-matrix .pattern-cell").count()==168
                assert patterns.locator(".pattern-hours .pattern-cell").count()==24
                assert patterns.locator(".pattern-days .pattern-cell").count()==7
                shot(patterns,"20-historical-traffic-patterns")
                if args.new_panels_only:
                    print("Browser page errors:",errors,flush=True)
                    browser.close()
                    if errors: raise RuntimeError("Dashboard page errors detected")
                    return
                health=page.locator("#network-health")
                crop(health,page.locator("#health-trends"),health,"03-health-overview")
                trend=page.locator("#health-trends")
                crop(trend,page.locator(".health-correlation"),health,"04-health-trends")
                shot(page.locator(".health-correlation"),"05-airtime-correlation")
                shot(health.locator(".health-table"),"06-device-diagnostics")
                shot(page.locator("#traffic-history"),"07-packet-activity")
                shot(panel("Error and diagnostic counters"),"08-error-counters")
                shot(panel("Channel airtime"),"09-channel-airtime")
                shot(panel("Networks"),"10-networks")
                shot(panel("Most active devices"),"11-most-active-devices")
                shot(page.locator("#routing-topology"),"12-routing-topology")
                shot(page.locator("#device-history"),"13-device-history")
                shot(page.locator("#communication-graph"),"14-communication-graph")
                shot(page.locator("#device-messages"),"15-device-messages")
                shot(panel("Recent packets"),"16-recent-packets")
                print("Browser page errors:",errors,flush=True)
                browser.close()
                if errors: raise RuntimeError("Dashboard page errors detected")
        finally:
            server.should_exit=True
            thread.join(timeout=10)


if __name__=="__main__":
    main()
