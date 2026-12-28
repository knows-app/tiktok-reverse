import json, os, sys, time
sys.path.insert(0, os.path.expanduser("~/tiktok-reverse-eval"))
import outlook_oauth_ttrev as oo
from tiktokflow import TikTokAPI
from tiktokflow.core.registration_profile import create_registration_profile
from tiktokflow.android.register import register_device

_di_u = open(os.path.expanduser("~/.proxy_secrets/di_resi_user.txt")).read().strip()
_di_p = open(os.path.expanduser("~/.proxy_secrets/di_resi_pass.txt")).read().strip()
px = f"http://{_di_u}__cr.it:{_di_p}@gw.dataimpulse.com:10005"

dev = create_registration_profile("android", "IT")
api = TikTokAPI(
    api_key=os.environ.get("TIKTOKFLOW_API_KEY") or open(os.path.expanduser("~/.proxy_secrets/tiktokflow_key.txt")).read().strip(),
    device=dev,
    proxy=px,
)

# 1. Register device on EU no1a host + persist cookies
api.device = register_device(device=api.device, signer=api._signer, proxy=px, persist_cookies=True)
api.transport.device = api.device

# 2. Bootstrap /service/2/dsign/ FIRST so device_guard is present on all MSSDK & passport calls
ds = api.refresh_device_guard()
print("device=%s iid=%s dsign=%s" % (api.device.device_id, api.device.install_id, ds.get("status")))

# 3. Run MSSDK cold start (dyn_task -> get_seed -> ri_report -> get_token)
rep = api.enroll(include_dc=False, include_dsign=False)
if not rep.seed_ok:
    time.sleep(1.5)
    sr = api.mssdk.get_seed()
    if sr and not (isinstance(sr, dict) and sr.get("status_code") not in (0, None)):
        rep.seed_ok = True
        rep.steps["get_seed"] = "ok"
print("enroll ready=%s steps=%s mssdk_tok=%s" % (
    rep.ready,
    rep.steps,
    "YES" if getattr(api.device.mssdk, "token", "") else "NO",
))

# 4. Pre-enroll wait required before send_code
print("waiting 15s pre_enroll_wait...")
time.sleep(15.0)

alias_file = os.path.expanduser("~/tiktok-reverse-eval/ttrev_aliases_fresh30.txt")
lines = [l.strip() for l in open(alias_file) if "|" in l]
p = lines[9].split("|")    # index of an unregistered verified alias
alias = p[0].strip()       # col 1 = alias
rt = p[2].strip()          # col 3 = refresh_token
cid = p[3].strip()         # col 4 = client_id
mailbox = p[-1].strip()    # col 6 = primary mailbox (NOT alias!)
print("alias=%s" % alias)
print("mailbox=%s" % mailbox)

# CRITICAL: snapshot BEFORE send_code
ignore_codes, mode = oo.snapshot_codes(mailbox, rt, cid)
print("mode=%s pre_codes=%d" % (mode, len(ignore_codes)))

pw = "M8!pLk99#nR"
st = int(time.time())
r1 = api.passport.send_email_code(
    alias,
    scene="register",
    reg_store_region="it",
    user_selected_region=0,
)
print("send_code: " + json.dumps(r1, default=str)[:300])
ticket = (r1.get("data", {}) or {}).get("email_ticket", "") if isinstance(r1, dict) else ""
print("ticket=%s" % (ticket[:20] if ticket else "EMPTY"))

otp = oo.poll_code(
    mailbox, rt, cid,
    platform="tiktok",
    timeout_s=75,
    min_epoch=st - 5,
    ignore_codes=ignore_codes,
    target_to=alias,
)
print("otp=%s" % str(otp))

if otp:
    # Step A: email_code_login (48.2.4 signup flow: returns error_code=1011 + email_code_key)
    r_cl = api.passport.email_code_login(
        alias,
        otp,
        type_=3433,
        account_sdk_source="app",
        enable_account_selection=1,
        multi_login=1,
        scene=0,
    )
    print("email_code_login: " + json.dumps(r_cl, default=str)[:400])
    cl_data = (r_cl.get("data") or {}) if isinstance(r_cl, dict) else {}
    email_code_key = str(cl_data.get("email_code_key") or cl_data.get("email_code") or cl_data.get("code_key") or "")
    print("email_code_key=%s" % (email_code_key[:24] if email_code_key else "EMPTY"))

    # Step B: verify_age + record_consent
    r_age = api.passport.verify_age("1996-05-15", reg_store_region="it", user_selected_region=0)
    print("verify_age: " + json.dumps(r_age, default=str)[:300])
    r_con = api.passport.record_consent()
    print("record_consent: " + json.dumps(r_con, default=str)[:300])

    # Step C: register_verify_login
    r2 = api.passport.register_verify_login(
        alias,
        email_code_key or ticket,
        birthday="1996-05-15",
        reg_store_region="it",
        user_selected_region=0,
    )
    print("verify: " + json.dumps(r2, default=str)[:500])
    d2 = (r2.get("data", {}) or {}) if isinstance(r2, dict) else {}
    sid = str(getattr(api.device, "sid_tt", "") or d2.get("session_key", "") or "")
    uid = str(d2.get("user_id_str") or d2.get("user_id") or getattr(api.device, "user_id", "") or "")
    if sid and uid:
        susp = api.user.suspension_status()
        print("*** CREATED! sid=%s uid=%s suspended=%s status_code=%s ***" % (sid[:30], uid, susp.get("suspended"), susp.get("status_code")))
        with open("created_accounts.jsonl", "a") as f:
            f.write(json.dumps({"email": alias, "user_id": uid, "sessionid": sid, "suspended": susp.get("suspended"), "suspension": susp, "device": api.device.to_dict(), "ts": int(time.time())}) + "\n")
    else:
        ec = d2.get("error_code") if isinstance(d2, dict) else "?"
        print("error_code=%s" % ec)
