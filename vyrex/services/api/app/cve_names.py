"""Vulnerabilities people call by a name. Only names that stand for ONE CVE are here: "PrintNightmare"
or "ProxyShell" mean several, and picking one of them would answer a different question."""
NAMES = {
    "log4shell": "CVE-2021-44228", "spring4shell": "CVE-2022-22965", "heartbleed": "CVE-2014-0160", "shellshock": "CVE-2014-6271",
    "eternalblue": "CVE-2017-0144", "bluekeep": "CVE-2019-0708", "zerologon": "CVE-2020-1472", "dirty cow": "CVE-2016-5195",
    "dirty pipe": "CVE-2022-0847", "pwnkit": "CVE-2021-4034", "baron samedit": "CVE-2021-3156", "looney tunables": "CVE-2023-4911",
    "regresshion": "CVE-2024-6387", "citrix bleed": "CVE-2023-4966", "citrixbleed": "CVE-2023-4966", "follina": "CVE-2022-30190",
    "text4shell": "CVE-2022-42889", "ghostcat": "CVE-2020-1938", "smbghost": "CVE-2020-0796",
}
SHOWN = {"CVE-2021-44228": "Log4Shell", "CVE-2022-22965": "Spring4Shell", "CVE-2014-0160": "Heartbleed", "CVE-2014-6271": "Shellshock",
         "CVE-2017-0144": "EternalBlue", "CVE-2023-4911": "Looney Tunables", "CVE-2021-4034": "PwnKit", "CVE-2022-0847": "Dirty Pipe"}
