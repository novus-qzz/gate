#!/usr/bin/env python3
"""本地直连 SSTP 检测包装器（绕过 Cloudflare Workers 平台限制）。

背景：Cloudflare Workers 的 connect() 被平台禁止连接 80/443 端口（官方文档错误码
"proxy request failed, cannot connect to the specified address"，提示改用 fetch）。
VPN Gate 的 SSTP 节点几乎全部监听 443，且 SSTP 握手本质是 HTTPS 上的 HTTP 请求，
因此从 Worker 内检测 SSTP 必然被平台拦截（实测 150/150 全部失败）。

本脚本在 GitHub Actions runner 上直接用 socket+ssl 对节点做 SSTP 探活：
TCP -> TLS（不校验证书）-> SSTP_DUPLEX_POST（HTTP POST），收到 HTTP/1.1 200 视为存活。
随后用 ip-api.com batch 接口批量补全出口归属（住宅/机房识别）。
复用 vpngate.py 的抓取/去重/优选/输出逻辑，仅替换检测路径。
"""
from __future__ import annotations

import re
import socket
import ssl
import time
from typing import Any

import vpngate as vg

SSTP_URI = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
# SSTP_DUPLEX_POST 请求体占位（184 字节 Crypto Binding 占位；探活只看 HTTP 响应）
SSTP_DUPLEX_BODY = bytes.fromhex("010000b80103b400") + b"\x00" * 176


def check_sstp_direct(host: str, port: int, timeout: float) -> dict[str, Any]:
    """对单个节点做 SSTP 直连探活，返回 {success, latency_ms, error/detail}。"""
    started = time.monotonic()
    tls: ssl.SSLSocket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        tls = ctx.wrap_socket(sock, server_hostname=host)
        request = (
            f"SSTP_DUPLEX_POST {SSTP_URI} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "SSTPCORRELATIONID: {00000000-0000-4000-8000-000000000001}\r\n"
            f"Content-Length: {len(SSTP_DUPLEX_BODY)}\r\n"
            "Content-Type: application/octet-stream\r\n"
            "\r\n"
        ).encode("latin-1") + SSTP_DUPLEX_BODY
        tls.sendall(request)
        chunks = b""
        while b"\r\n" not in chunks and len(chunks) < 4096:
            part = tls.recv(2048)
            if not part:
                break
            chunks += part
        latency_ms = int((time.monotonic() - started) * 1000)
        first_line = chunks.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
        if re.search(r"HTTP/[\d.]+\s+200", first_line):
            return {"success": True, "latency_ms": latency_ms, "detail": first_line}
        return {"success": False, "latency_ms": latency_ms, "error": f"SSTP 响应: {first_line or '空响应'}"}
    except Exception as exc:  # noqa: BLE001
        return {
            "success": False,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        try:
            if tls is not None:
                tls.close()
        except Exception:  # noqa: BLE001
            pass


def _stub(node: Any) -> dict[str, Any]:
    result = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": vg.datetime.now(vg.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
        }
    )
    return result


def _check_once_local(
    node: Any,
    session: Any,
    worker_base: str,
    timeout: float,
) -> dict[str, Any]:
    result = _stub(node)
    probe = check_sstp_direct(node.host, node.port, timeout)
    success = bool(probe.get("success"))
    result["success"] = success
    result["status"] = "success" if success else "failed"
    result["latency_ms"] = probe.get("latency_ms")
    result["error"] = None if success else (probe.get("error") or "check failed")
    if success:
        # 本地模式下出口即节点自身；归属信息由 enrich_geo 批量补全
        result["exit"] = {"ip": node.ip or node.host}
        result["residential"] = "unknown"
    return result


def enrich_geo(results: list[dict[str, Any]], session: Any, timeout: float) -> None:
    """为存活节点批量补全出口归属（ip-api.com batch，100 IP/请求，免费无 key）。"""
    targets = [r for r in results if r.get("success") and (r.get("ip") or r.get("host"))]
    if not targets:
        return
    for start in range(0, len(targets), 100):
        batch = targets[start : start + 100]
        payload = [r.get("ip") or r.get("host") or "" for r in batch]
        try:
            resp = session.post(
                "http://ip-api.com/batch?fields=status,country,countryCode,city,as,isp,org,hosting,query",
                json=payload,
                timeout=timeout,
            )
            if resp.status_code != 200:
                continue
            rows = resp.json()
        except Exception:  # noqa: BLE001
            continue
        for r, row in zip(batch, rows):
            if not isinstance(row, dict) or row.get("status") != "success":
                continue
            org = str(row.get("org") or row.get("isp") or row.get("as") or "")
            r["exit"] = {
                "ip": row.get("query"),
                "country": row.get("country"),
                "country_code": row.get("countryCode"),
                "city": row.get("city"),
                "continent": None,
                "asn": None,
                "org": org,
                "is_datacenter": bool(row.get("hosting")),
            }
            r["residential"] = vg.classify_network(org, bool(row.get("hosting")))


def main() -> None:
    started = time.time()
    # 强制本地直连模式：忽略 CHECK_WORKER/DOMAIN，绕过 CF Workers connect() 443 限制
    vg.normalize_worker_base = lambda raw: "local"  # type: ignore[assignment]
    vg._check_once = _check_once_local  # type: ignore[assignment]

    cfg = vg.Config.load()
    api_session = vg.make_session(pool_size=8, retries=2)
    worker_session = vg.make_session(pool_size=cfg.concurrency, retries=0)

    vg.log("CONFIG", "检测方式: runner 本地直连 SSTP（无 Worker）")
    vg.log(
        "CONFIG",
        f"并发 {cfg.concurrency}, 重试 {cfg.check_retries}, 单节点超时 {cfg.check_timeout}s, "
        f"检测上限 {cfg.max_check_nodes or '不限'}, 优质节点入口倍数 x{cfg.edge_per_node}",
    )

    rows, source = vg.fetch_vpngate(cfg, api_session)
    raw_count = len(rows)
    if raw_count == 0:
        vg.die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

    sstp_nodes = vg.to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        vg.die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

    unique_nodes = vg.prioritize(vg.dedupe_nodes(sstp_nodes))
    total_unique = len(unique_nodes)
    if cfg.max_check_nodes > 0 and total_unique > cfg.max_check_nodes:
        unique_nodes = unique_nodes[: cfg.max_check_nodes]
        vg.log(
            "VPN GATE",
            f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique} "
            f"(按额度上限截取前 {len(unique_nodes)} 个优质候选)",
        )
    else:
        vg.log("VPN GATE", f"合并原始节点 {raw_count}, SSTP {sstp_count}, 双重去重后 {total_unique}")

    vg.log("DIRECT CHECK", f"提交检测: {len(unique_nodes)}")

    check_started = time.time()
    results, timed_out = vg.check_all(unique_nodes, worker_session, cfg)
    elapsed = time.time() - check_started
    enrich_geo(results, api_session, min(cfg.check_timeout, 15.0))

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    vg.log("DIRECT CHECK", f"成功 {len(success)}, 失败 {len(failed)}, 用时 {elapsed:.1f}s")

    if unique_nodes and not success:
        vg.die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
        vg.die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )

    edge_hosts, edge_total = vg.resolve_edge_hosts(cfg, api_session)
    edge_alive = len(edge_hosts)

    data = vg.build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        worker_host="local-direct",
        duration_s=time.time() - started,
        timed_out=timed_out,
        edge_total=edge_total,
        edge_alive=edge_alive,
        worker_requests=0,
    )
    data_path, html_path, nodes_path, nodes_text = vg.write_outputs(data, cfg, edge_hosts)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    vg.log("RESULT", f"可用出口 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
    vg.log("WEBSITE", f"生成 {vg._display_path(data_path)}")
    vg.log("WEBSITE", f"生成 {vg._display_path(html_path)}")
    vg.log("WEBSITE", f"生成 {vg._display_path(nodes_path)}")
    vg.write_step_summary(data, nodes_count, cfg)
    vg.log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        vg.die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        vg.die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
