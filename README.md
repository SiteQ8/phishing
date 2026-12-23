# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> Phishing Monitor

<!-- film -->
![Ten seconds of Phishing Monitor: the word hamoor is added, five names that carry it arrive from certificates and from newly registered domains, and a blue line is under the part that matched](docs/about/flow.gif)

Type your company’s name and leave the page open. It lists the new certificates and the new domains that carry it, with no server and nothing to install.

**[Open it](https://siteq8.github.io/phishing/)** | [How it works](https://siteq8.github.io/phishing/about/) | [بالعربية](#بالعربية)
<!-- /film -->

The monitor is one page that runs in your browser. To run your own copy:

```bash
git clone https://github.com/SiteQ8/phishing.git
cd phishing
python3 -m http.server 8000 --directory docs
```

`node tests/match.test.js` asks the page's own code which names it keeps, what it marks in them and what it says about its sources.

## Use it

1. Add a word in letters, digits and hyphens, with no ending: `mybrand`, not `mybrand.example`.
2. Leave the page open. Names appear as they are found, and a name can be opened to see who issued its certificate and until when.
3. Dismiss what you have checked, and export the rest as JSON for your team.

Settings holds the rest: how alike a name must be, how often to look for new names, a sound, and email alerts through your own EmailJS account.

## Where the names come from

| Source | What it gives | What it receives from you |
|---|---|---|
| CertStream, `certstream.calidog.io` | Every new certificate, as it reaches the public logs. The page filters them itself | Nothing. It is read only while there is a word on your list |
| The free openSquat service, `api.domainsec.io` | Names registered in the last days that resemble a word. Five questions a day, one for each word | Your words |

## How a name is judged

| The name | Alike | Risk |
|---|---|---|
| Contains the word | 90% | High |
| Is close to the word, by edit distance | From the percentage in Settings, 75% at first | High from 90%, medium from 75% |

Both sources are judged this way. The ending does not count, and each part between dots and hyphens is compared on its own, so `ham0or.example` and `ham0or-secure.example` are both found for the word `hamoor`, which is an invented company.

The part of the name that earned its place is underlined in blue. The rules are in `docs/match.js`, and [the page about the tool](https://siteq8.github.io/phishing/about/) lets you try them on a name of your own.

Only high and medium names stay on the list. The page shows the latest 20, and the export holds them all.

## Limits

- It works while the page is open. For a watch that never sleeps, run [PhishWatch](https://github.com/SiteQ8/PhishWatch) on a server.
- One changed letter leaves a word of four letters 75% alike, which is enough for the list. A word of three is then 67% alike: it shows only under Certificates, and only when the percentage in Settings is 65 or less.
- Short words are one letter away from ordinary ones, and they sit inside others, as `dar` does in `calendar`. A longer word, or two words joined by a hyphen, brings fewer names that are not about you.
- Your words, results and email settings are kept in the storage of the browser, and anyone who uses the same browser can read them.
- A name on the list deserves a look. It does not prove that its owner is a fraudster.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

My textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), takes two things from this page: what the certificate logs give away before a fake site is live in chapter 7, and a lab in chapter 19 in which a student watches the name of an invented organisation from the browser.

Phishing Monitor is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
اكتب اسم شركتك ولا تغلق الصفحة، فتكتب لك ما يحمله من شهادات جديدة ونطاقات جديدة، بلا خادم ولا تثبيت.

**[افتحها](https://siteq8.github.io/phishing/)** | [شرحها](https://siteq8.github.io/phishing/about/ar/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

ينتقل من هذه الصفحة إلى كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) شيئان، هما ما تكشفه سجلات الشهادات قبل أن يعمل الموقع المزيف في الفصل الخامس، وتمرين في الفصل الرابع عشر يراقب فيه الطالب اسم جهة مختلقة من متصفحه.

&rlm;Phishing Monitor من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
