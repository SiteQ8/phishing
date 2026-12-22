<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Phishing Monitor">
  </picture>
</p>
<!-- /logo -->

# Phishing Monitor

Phishing Monitor is a page that runs in your browser and watches for names that imitate you. You give it words, such as the name of your company or product. It reads new certificates and newly registered names, and shows the ones that carry a word from your list.

**[Open the monitor](https://siteq8.github.io/phishing/)**

![The monitor before a first word is added](docs/about/shot-en.webp)

There is nothing to install. To run your own copy:

```bash
git clone https://github.com/SiteQ8/phishing.git
cd phishing
python3 -m http.server 8000 --directory docs
```

`node tests/match.test.js` asks the page's own code which names it keeps and what it says about its sources.

## Use it

1. Add a word in letters, digits and hyphens, with no ending: `mybrand`, not `mybrand.com`.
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
| Is the word itself | 100% | High |
| Contains the word | 90% | High |
| Is close to the word, by edit distance | From the percentage in Settings, 75% at first | High from 90%, medium from 75% |

The ending does not count, and each part between dots and hyphens is compared on its own, so `paypa1.com` and `paypa1-secure.com` are both found for the word `paypal`.

Only high and medium names stay on the list. The page shows the latest 20, and the export holds them all.

## Limits

- It works while the page is open. For a watch that never sleeps, run [PhishWatch](https://github.com/SiteQ8/PhishWatch) on a server.
- One changed letter leaves a word of four letters 75% alike, which is enough for the list. A word of three is then 67% alike: it shows only under Certificates, and only when the percentage in Settings is 65 or less.
- Short words are one letter away from ordinary ones. Raise the percentage when too many names appear.
- Newly registered names are judged by edit distance alone, so one that runs your word into another, such as `paypallogin.com`, stays in its own panel and does not reach the list.
- Your words, results and email settings are kept in the storage of the browser, and anyone who uses the same browser can read them.
- A name on the list deserves a look. It does not prove that its owner is a fraudster.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Phishing Monitor is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Whoever does the lab sees names issued today and not in the year of printing, so the examples stay fresh between two editions. It adds:

- What the certificate logs give away before a fake site is live (chapter 7, Cryptography and Trust Infrastructure)
- A lab in which a student watches the name of a fictional organisation from the browser (chapter 19, Security Operations, Threat Intelligence and Incident Response)

The [About page](https://siteq8.github.io/phishing/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

صفحة تراقب الشهادات الجديدة وأسماء المواقع المسجلة حديثا، وتعرض ما يحمل منها كلمة تخصك مثل اسم شركتك.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

من يطبق التمرين يرى أسماء صدرت اليوم لا أسماء من سنة الطبع، فتبقى الأمثلة جديدة بين طبعة وأخرى.

- ما تكشفه سجلات الشهادات قبل أن يعمل الموقع المزيف (الفصل 5، التشفير)
- تمرين عملي يراقب فيه الطالب اسم جهة وهمية من متصفحه (الفصل 14، مراقبة الأمن والعمليات الأمنية)

في [صفحة عن الأداة](https://siteq8.github.io/phishing/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
