# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> Phishing Monitor

<!-- film -->
![Ten seconds of Phishing Monitor: the word hamoor is added, the count of certificates runs, and four names that carry it arrive, each with the age of its domain and the issuer of its certificate](docs/about/flow.gif)

Type your company’s name and leave the page open. It lists the new certificates that carry it and how new each domain is, with no server and nothing to install.

**[Open it](https://siteq8.github.io/phishing/)** | [How it works](https://siteq8.github.io/phishing/about/) | [بالعربية](#بالعربية)
<!-- /film -->

The monitor is one page that runs in your browser. To run your own copy:

```bash
git clone https://github.com/SiteQ8/phishing.git
cd phishing
python3 -m http.server 8000 --directory docs
```

`node --test` asks the page's own code which names it keeps and what it marks in them, and tries its reader on a small log of its own.

## Use it

1. Add a word in letters, digits and hyphens, with no ending: `mybrand`, not `mybrand.example`. An Arabic word works too, because the page turns the `xn--` form of a name back into its letters.
2. Leave the page open. Names appear seconds after their certificates are logged. Open one to see who issued the certificate, until when, and when the domain was registered.
3. Dismiss what you have checked, and export the rest as JSON for your team.

**New domains** shows only the names on domains that are less than 30 days old. Many fake sites stand on a domain that was registered days before, so look at these first.

Settings holds the rest: how alike a name must be, a sound, and email alerts through your own EmailJS account, ten an hour at most.

## Where the names come from

Whoever issues a certificate writes it into public logs. Two of them, Gouda and Eszigno, let a browser read as much as it needs, and they [publish the names alone](https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md), 256 certificates to a file of about 6 KB. The page reads those files itself, so there is no server in the middle. `docs/logs.js` is the reader.

| What is asked | What for | What it receives from you |
|---|---|---|
| Gouda and Eszigno. When one of them does not answer, the next log that lets a browser in takes its place | Every new certificate they hold. The page filters them itself | Nothing. They are read only while there is a word on your list |
| `www.gstatic.com` | The public list of logs, once at the start | Nothing |
| The registry of the ending, from the list at `data.iana.org` | When the domain of a name was registered | The domain that was found. Settings can turn this off |

On 24 December 2026 I took 1,427 new certificates from nine other logs, and 84% of them were in these two as well. Tuscolo and Trastevere let a browser in too, but they refuse most of what it asks, so the page keeps them in reserve.

## How a name is judged

| The name | Alike | Risk |
|---|---|---|
| Contains the word | 90% | High |
| Is close to the word, by edit distance | From the percentage in Settings, 75% at first | High from 90%, medium from 75% |
| Is close to the word because a letter in it comes from another alphabet, such as a Cyrillic а | The same | High |

The ending does not count, and each part between dots and hyphens is compared on its own, so `ham0or.example` and `ham0or-secure.example` are both found for the word `hamoor`, which is an invented company.

The part of the name that earned its place is underlined in blue. The rules are in `docs/match.js`, and [the page about the tool](https://siteq8.github.io/phishing/about/) lets you try them on a name of your own.

Below 75% the risk is low, and such names appear only when you lower the percentage. The page shows the latest 20 and keeps the latest 1000, and the export holds them all. A name you have dismissed does not come back when its certificate is renewed.

## Limits

- It works while the page is open. For a watch that never sleeps, run [PhishWatch](https://github.com/SiteQ8/PhishWatch) on a server.
- It reads 35 to 50 MB an hour, so leave it on a computer and not on a phone.
- About one certificate in six is in neither of the two logs, so the page does not see it.
- The registries of many country endings give no public date, and `.kw` is one of them.
- One changed letter leaves a word of four letters 75% alike, which is enough for the list. A word of three is then 67% alike, so it needs the percentage in Settings at 65 or less.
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
اكتب اسم شركتك ولا تغلق الصفحة، فتكتب لك كل شهادة جديدة تحمله ومتى سجل نطاقها، بلا خادم ولا تثبيت.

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
