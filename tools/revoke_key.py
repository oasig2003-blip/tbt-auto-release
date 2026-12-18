# -*- coding: utf-8 -*-
"""인증키 취소/복구 → revoked.json 갱신 + 판매자 서명 (GitHub Actions 에서 실행, 비밀키는 Secret PRIVATE_KEY)

python tools/revoke_key.py --id tb4300 --action 취소 --note "PPF 납품 종료"
python tools/revoke_key.py --id tb4300 --action 복구
"""
import argparse
import base64
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

KST = timezone(timedelta(hours=9))
PATH = Path(__file__).resolve().parent.parent / "revoked.json"


def canonical(data):          # 오토리 revoke.py 의 canonical 과 똑같아야 함
    body = {"updated": data.get("updated", ""), "revoked": data.get("revoked", [])}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True)
    ap.add_argument("--action", choices=["취소", "복구"], required=True)
    ap.add_argument("--note", default="")
    a = ap.parse_args()
    uid = a.id.strip().lower()
    if not uid:
        raise SystemExit("아이디가 비었습니다")

    data = json.loads(PATH.read_text(encoding="utf-8")) if PATH.exists() else {"revoked": []}
    lst = [r for r in data.get("revoked", []) if r.get("id", "").lower() != uid]
    now = datetime.now(KST)
    if a.action == "취소":
        lst.append({"id": uid, "date": now.strftime("%Y-%m-%d"), "note": a.note.strip()})
    lst.sort(key=lambda r: r["id"])
    data = {"updated": now.isoformat(timespec="seconds"), "revoked": lst}

    pem = os.environ["PRIVATE_KEY"].encode()
    key = serialization.load_pem_private_key(pem, password=None)
    data["sig"] = base64.urlsafe_b64encode(key.sign(canonical(data))).decode().rstrip("=")
    PATH.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"✅ {uid} {a.action} 완료 ({now:%Y-%m-%d %H:%M})")
    if a.action == "취소":
        print("   → 이 아이디의 오토리는 다음 실행 때(켜져 있으면 6시간 안에) 체험판으로 바뀝니다.")
        print("   → 이 날짜 이전에 발급한 이 아이디의 인증키는 모두 사용 중지됩니다.")
    else:
        print("   → 예전 인증키를 다시 쓸 수 있습니다. (오토리를 다시 켜고 인증키를 다시 넣어 주세요)")
    print(f"현재 취소 목록 {len(lst)}건: " + ", ".join(r['id'] for r in lst))


if __name__ == "__main__":
    main()
