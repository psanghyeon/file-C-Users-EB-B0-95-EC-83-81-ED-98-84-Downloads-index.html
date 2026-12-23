#!/usr/bin/env python3
"""피싱 URL 점검기.

URL 문자열의 구조만 분석해 위험 신호를 점수화한다.
네트워크에 접속하지 않으며, 표준 라이브러리만 사용한다.

한계
  - 점수와 기준값은 경험적 규칙이며 실제 피싱 데이터로 검증하지 않았다.
  - "낮음" 판정은 안전을 보장하지 않는다.
  - 블랙리스트 조회, 인증서 확인, 리다이렉트 추적은 하지 않는다.

사용법
  python phishing_check_pro.py http://example.com/login
  python phishing_check_pro.py -f urls.txt
  python phishing_check_pro.py --json example.com
  python phishing_check_pro.py            (대화형)

종료 코드
  0: 모두 "낮음"   1: "주의" 또는 "위험" 있음   2: 입력 오류
"""

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote, urlsplit

DANGER_SCORE = 50
CAUTION_SCORE = 20

# 브랜드별 공식 도메인. 일부만 담았으므로 사용 전에 확인하고 보완해야 한다.
BRANDS = {
    "naver": {"naver.com", "naver.net", "navercorp.com", "naver.me"},
    "kakao": {"kakao.com", "kakaocorp.com", "kakaobank.com", "kakaopay.com"},
    "daum": {"daum.net"},
    "coupang": {"coupang.com"},
    "toss": {"toss.im"},
    "kbstar": {"kbstar.com"},
    "shinhan": {"shinhan.com"},
    "wooribank": {"wooribank.com"},
    "hanabank": {"hanabank.com"},
    "nonghyup": {"nonghyup.com"},
    "google": {"google.com", "google.co.kr"},
    "apple": {"apple.com"},
    "microsoft": {"microsoft.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.co.kr", "amazon.co.jp"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
}
OFFICIAL_DOMAINS = set().union(*BRANDS.values())

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "han.gl", "me2.do", "vo.la", "url.kr", "naver.me",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq",
    "click", "icu", "cyou", "rest", "cfd",
}

# 공개 접미사 목록(PSL) 전체가 아닌 자주 쓰는 2단계 접미사만 처리한다.
TWO_LEVEL_SUFFIXES = {
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "re.kr", "pe.kr",
    "co.uk", "org.uk", "ac.uk", "co.jp", "or.jp", "ne.jp",
    "com.cn", "com.au", "com.br", "com.tw", "com.hk",
}

KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "password", "banking", "wallet", "auth", "gift", "prize", "refund",
)

DANGEROUS_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".js", ".vbs",
    ".ps1", ".jar", ".hta", ".lnk", ".iso",
)

# 라틴 문자와 모양이 비슷한 키릴·그리스 문자 (일부)
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d", "ӏ": "l", "ο": "o", "α": "a",
    "ν": "v", "ι": "i",
})


@dataclass
class Result:
    url: str
    host: str = ""
    score: int = 0
    level: str = "낮음"
    reasons: list = field(default_factory=list)
    error: str = ""

    def add(self, points, reason):
        self.score += points
        self.reasons.append(f"+{points} {reason}")


def registered_domain(host):
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def parse_ip(host):
    """IP 주소이면 (True, 난독화 여부)를 반환한다."""
    try:
        ipaddress.ip_address(host)
        return True, False
    except ValueError:
        pass
    # 브라우저는 10진수·16진수·8진수 표기도 IPv4로 해석한다.
    labels = host.split(".")
    if len(labels) <= 4 and all(re.fullmatch(r"0x[0-9a-f]*|[0-9]+", p) for p in labels):
        return True, True
    return False, False


def decode_label(label):
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def scripts_of(label):
    return {
        unicodedata.name(ch, "UNKNOWN").split()[0]
        for ch in label if ch.isalpha()
    }


def edit_distance(a, b):
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (ca != cb),
            ))
        previous = current
    return previous[-1]


def check_brand(result, host, domain):
    if domain in OFFICIAL_DOMAINS:
        return
    name = decode_label(domain.split(".")[0])
    skeleton = name.translate(CONFUSABLES)
    swapped = (skeleton.replace("rn", "m").replace("vv", "w")
               .translate(str.maketrans("0135", "oles")))
    tokens = {decode_label(t) for t in re.split(r"[.]", host)}
    tokens |= {t for label in tokens for t in label.split("-")}

    for brand in BRANDS:
        combined = {brand} | {brand + k for k in KEYWORDS} | {k + brand for k in KEYWORDS}
        if name != brand and (skeleton == brand or swapped == brand):
            result.add(45, f"'{brand}'와 모양이 비슷한 문자를 사용한 도메인")
        elif tokens & combined:
            result.add(35, f"'{brand}' 이름이 있으나 등록된 공식 도메인이 아님: {domain}")
        elif len(brand) >= 5 and edit_distance(name, brand) == 1:
            result.add(45, f"'{brand}'와 한 글자 차이인 도메인")
        else:
            continue
        return


def analyze(url):
    url = url.strip()
    result = Result(url=url)
    if not url:
        result.error = "빈 입력"
        return result

    lowered = url.lower()
    for scheme in ("javascript:", "data:", "vbscript:", "file:"):
        if lowered.startswith(scheme):
            result.add(60, f"웹 주소가 아닌 위험 스킴: {scheme}")
            result.level = "위험"
            return result

    target = url
    if "\\" in target:
        result.add(20, "역슬래시 포함 (브라우저는 '/'로 해석)")
        target = target.replace("\\", "/")

    explicit = re.match(r"(?i)(https?):/*", target)
    if explicit:
        target = f"{explicit.group(1).lower()}://{target[explicit.end():]}"
    elif not re.match(r"[a-zA-Z][a-zA-Z0-9+.\-]*://", target):
        target = "http://" + target  # 스킴 생략 입력: HTTP 감점은 하지 않는다.

    try:
        parts = urlsplit(target)
        port = parts.port
        raw_host = parts.hostname or ""
    except ValueError as exc:
        result.error = f"URL 해석 실패: {exc}"
        return result

    decoded_host = unquote(raw_host)
    host = unicodedata.normalize("NFKC", decoded_host).replace("。", ".").lower().rstrip(".")
    if not host or any(ch.isspace() or ch in "/?#@" for ch in host):
        result.error = "올바른 호스트 이름이 없음"
        return result
    result.host = host

    if decoded_host != raw_host:
        result.add(25, "호스트 이름이 퍼센트 인코딩됨")
    elif unicodedata.normalize("NFKC", raw_host) != raw_host or "。" in raw_host:
        result.add(25, "호스트 이름에 전각 문자 등 변형 문자 사용")

    if explicit and parts.scheme == "http":
        result.add(10, "암호화되지 않은 HTTP 연결")
    elif parts.scheme not in ("http", "https"):
        result.add(20, f"웹 주소가 아닌 스킴: {parts.scheme}")

    if parts.username is not None:
        result.add(35, f"'@' 앞부분은 주소가 아님. 실제 접속 대상: {host}")
        if "." in parts.username:
            result.add(20, "'@' 앞부분이 도메인처럼 꾸며짐")

    if port not in (None, 80, 443):
        result.add(15, f"일반적이지 않은 포트: {port}")

    is_ip, obfuscated = parse_ip(host)
    if is_ip:
        result.add(30, "도메인 대신 IP 주소 사용")
        if obfuscated:
            result.add(20, "IP 주소를 일반적이지 않은 형식으로 표기")
    else:
        domain = registered_domain(host)
        labels = host.split(".")

        decoded = [decode_label(label) for label in labels]
        if any(label.startswith("xn--") for label in labels) or not host.isascii():
            result.add(25, f"국제화 도메인(IDN): {'.'.join(decoded)}")
            if any("LATIN" in s and s & {"CYRILLIC", "GREEK"}
                   for s in map(scripts_of, decoded)):
                result.add(25, "한 단어 안에 서로 다른 문자 체계를 혼용")

        if domain in SHORTENERS:
            result.add(20, "단축 URL: 최종 목적지를 알 수 없음")
        if labels[-1] in SUSPICIOUS_TLDS:
            result.add(15, f"주의가 필요한 최상위 도메인: .{labels[-1]}")

        subdomains = len(labels) - len(domain.split("."))
        if subdomains >= 3:
            result.add(15, f"하위 도메인 과다: {subdomains}단계")
        if domain.split(".")[0].removeprefix("xn--").count("-") >= 3:
            result.add(10, "도메인에 하이픈 과다")

        check_brand(result, host, domain)

    if is_ip or registered_domain(host) not in OFFICIAL_DOMAINS:
        text = f"{host}{parts.path}{parts.query}".lower()
        found = [k for k in KEYWORDS if k in text]
        if found:
            result.add(min(10 * len(found), 20), f"민감 키워드: {', '.join(found)}")

    path = unquote(parts.path).lower()
    if path.endswith(DANGEROUS_EXTENSIONS):
        result.add(25, "실행 파일 형식의 다운로드 경로")
    if re.search(r"https?://", unquote(parts.query).lower()) or "//" in parts.path:
        result.add(15, "주소 안에 다른 주소나 '//'가 포함됨 (리다이렉트 가능성)")
    if len(url) >= 100:
        result.add(10, f"URL 길이 과다: {len(url)}자")

    result.score = min(result.score, 100)
    if result.score >= DANGER_SCORE:
        result.level = "위험"
    elif result.score >= CAUTION_SCORE:
        result.level = "주의"
    return result


def printable(text):
    """제어 문자가 터미널에 그대로 출력되지 않게 한다."""
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)


def show(result):
    print(f"\nURL : {printable(result.url)}")
    if result.error:
        print(f"오류: {printable(result.error)}")
        return
    if result.host:
        print(f"호스트: {printable(result.host)}")
    print(f"판정: {result.level} ({result.score}점)")
    for reason in result.reasons:
        print(f"  {printable(reason)}")
    if not result.reasons:
        print("  탐지된 위험 신호 없음 (안전을 보장하지 않음)")


def exit_code(results):
    if any(r.error for r in results):
        return 2
    return 1 if any(r.level != "낮음" for r in results) else 0


def interactive():
    print("피싱 URL 점검기 (종료: q)")
    while True:
        try:
            line = input("\n점검할 URL> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if line.lower() in ("q", "quit", "exit"):
            return 0
        if line:
            show(analyze(line))


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(description="피싱 URL 점검기 (오프라인 분석)")
    parser.add_argument("urls", nargs="*", help="점검할 URL")
    parser.add_argument("-f", "--file", help="URL 목록 파일 (한 줄에 하나, #은 주석)")
    parser.add_argument("--json", action="store_true", help="JSON으로 출력")
    args = parser.parse_args(argv)

    urls = list(args.urls)
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig") as handle:
                urls += [s for s in map(str.strip, handle) if s and not s.startswith("#")]
        except (OSError, UnicodeError) as exc:
            print(f"파일을 읽을 수 없습니다: {exc}", file=sys.stderr)
            return 2

    if not urls:
        if args.file:
            print("점검할 URL이 없습니다.", file=sys.stderr)
            return 2
        return interactive()

    results = [analyze(u) for u in urls]
    if args.json:
        print(json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2))
    else:
        for result in results:
            show(result)
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
