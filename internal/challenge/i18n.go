package challenge

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// Text is the interstitial's wording in one language. Lead takes the site
// name; Script goes to the page script (main.ts reads it from the ab-l meta).
type Text struct {
	Lang, Dir                          string
	Title, Lead, NoScript, NoScriptRef string
	Imprint, Privacy                   string
	Script                             map[string]string
}

// ScriptJSON is Script for the ab-l meta tag.
func (t Text) ScriptJSON() string {
	b, _ := json.Marshal(t.Script)
	return string(b)
}

var texts = map[string]Text{
	"en": {Lang: "en", Title: "Checking your browser",
		Lead:        "%s is making sure you're a person. This takes a second.",
		NoScript:    "Please enable JavaScript to continue.",
		NoScriptRef: "If you can't, send the site owner this reference:",
		Imprint:     "Imprint", Privacy: "Privacy",
		Script: map[string]string{
			"failed":  "We couldn't verify your browser. If this keeps happening, try another browser or disable automation extensions.",
			"slow":    "Still checking. Slower devices can take up to a minute.",
			"offline": "Couldn't reach the server. Check your connection, then reload the page.",
			"stuck":   "This is taking too long. Please reload the page.",
			"busy":    "The site is very busy right now. Please try again in a minute.",
			"loop":    "The check keeps starting over. Please try another browser, or send the reference below to the site owner.",
			"more":    "One more step: please confirm you're a person.",
			"cont":    "Continue",
			"broken":  "Something went wrong. Please reload.",
			"ref":     "Reference:",
			"cookies": "Your browser is blocking cookies, so the check can't remember that you passed. Allow cookies for this site, then reload the page.",
		}},
	"fr": {Lang: "fr", Title: "Vérification de votre navigateur",
		Lead:        "%s vérifie que vous êtes une personne. Cela prend une seconde.",
		NoScript:    "Veuillez activer JavaScript pour continuer.",
		NoScriptRef: "Si vous ne pouvez pas, envoyez cette référence au propriétaire du site :",
		Imprint:     "Mentions légales", Privacy: "Confidentialité",
		Script: map[string]string{
			"failed":  "Nous n'avons pas pu vérifier votre navigateur. Si cela se reproduit, essayez un autre navigateur ou désactivez les extensions d'automatisation.",
			"slow":    "Vérification en cours. Sur les appareils plus lents, cela peut prendre jusqu'à une minute.",
			"offline": "Impossible de joindre le serveur. Vérifiez votre connexion, puis rechargez la page.",
			"stuck":   "Cela prend trop de temps. Veuillez recharger la page.",
			"busy":    "Le site est très sollicité en ce moment. Veuillez réessayer dans une minute.",
			"loop":    "La vérification recommence sans cesse. Essayez un autre navigateur, ou envoyez la référence ci-dessous au propriétaire du site.",
			"more":    "Encore une étape : veuillez confirmer que vous êtes une personne.",
			"cont":    "Continuer",
			"broken":  "Une erreur s'est produite. Veuillez recharger la page.",
			"ref":     "Référence :",
			"cookies": "Votre navigateur bloque les cookies, la vérification ne peut donc pas retenir que vous l'avez réussie. Autorisez les cookies pour ce site, puis rechargez la page.",
		}},
	"de": {Lang: "de", Title: "Ihr Browser wird überprüft",
		Lead:        "%s prüft, ob Sie ein Mensch sind. Das dauert nur einen Moment.",
		NoScript:    "Bitte aktivieren Sie JavaScript, um fortzufahren.",
		NoScriptRef: "Falls das nicht möglich ist, senden Sie dem Betreiber der Website diese Referenz:",
		Imprint:     "Impressum", Privacy: "Datenschutz",
		Script: map[string]string{
			"failed":  "Ihr Browser konnte nicht überprüft werden. Wenn das wiederholt passiert, versuchen Sie einen anderen Browser oder deaktivieren Sie Automatisierungserweiterungen.",
			"slow":    "Die Prüfung läuft noch. Auf langsameren Geräten kann sie bis zu einer Minute dauern.",
			"offline": "Der Server ist nicht erreichbar. Prüfen Sie Ihre Verbindung und laden Sie die Seite dann neu.",
			"stuck":   "Das dauert zu lange. Bitte laden Sie die Seite neu.",
			"busy":    "Die Website ist gerade stark ausgelastet. Bitte versuchen Sie es in einer Minute erneut.",
			"loop":    "Die Prüfung beginnt immer wieder von vorn. Versuchen Sie einen anderen Browser oder senden Sie dem Betreiber der Website die Referenz unten.",
			"more":    "Noch ein Schritt: Bitte bestätigen Sie, dass Sie ein Mensch sind.",
			"cont":    "Weiter",
			"broken":  "Etwas ist schiefgelaufen. Bitte laden Sie die Seite neu.",
			"ref":     "Referenz:",
			"cookies": "Ihr Browser blockiert Cookies, daher kann sich die Prüfung nicht merken, dass Sie sie bestanden haben. Erlauben Sie Cookies für diese Website und laden Sie die Seite neu.",
		}},
	"es": {Lang: "es", Title: "Comprobando tu navegador",
		Lead:        "%s está comprobando que eres una persona. Solo tarda un segundo.",
		NoScript:    "Activa JavaScript para continuar.",
		NoScriptRef: "Si no puedes, envía esta referencia al propietario del sitio:",
		Imprint:     "Aviso legal", Privacy: "Privacidad",
		Script: map[string]string{
			"failed":  "No hemos podido verificar tu navegador. Si vuelve a ocurrir, prueba con otro navegador o desactiva las extensiones de automatización.",
			"slow":    "Seguimos comprobando. En dispositivos más lentos puede tardar hasta un minuto.",
			"offline": "No se pudo conectar con el servidor. Comprueba tu conexión y vuelve a cargar la página.",
			"stuck":   "Esto está tardando demasiado. Vuelve a cargar la página.",
			"busy":    "El sitio está muy ocupado en este momento. Inténtalo de nuevo dentro de un minuto.",
			"loop":    "La comprobación vuelve a empezar una y otra vez. Prueba con otro navegador o envía la referencia de abajo al propietario del sitio.",
			"more":    "Un paso más: confirma que eres una persona.",
			"cont":    "Continuar",
			"broken":  "Algo ha salido mal. Vuelve a cargar la página.",
			"ref":     "Referencia:",
			"cookies": "Tu navegador bloquea las cookies, así que la comprobación no puede recordar que la superaste. Permite las cookies para este sitio y vuelve a cargar la página.",
		}},
	"pt": {Lang: "pt", Title: "Verificando seu navegador",
		Lead:        "%s está verificando se você é uma pessoa. Isso leva só um segundo.",
		NoScript:    "Ative o JavaScript para continuar.",
		NoScriptRef: "Se não for possível, envie esta referência ao responsável pelo site:",
		Imprint:     "Aviso legal", Privacy: "Privacidade",
		Script: map[string]string{
			"failed":  "Não foi possível verificar seu navegador. Se isso continuar acontecendo, tente outro navegador ou desative as extensões de automação.",
			"slow":    "Ainda verificando. Em dispositivos mais lentos, isso pode levar até um minuto.",
			"offline": "Não foi possível acessar o servidor. Verifique sua conexão e recarregue a página.",
			"stuck":   "Isso está demorando demais. Recarregue a página.",
			"busy":    "O site está muito ocupado no momento. Tente novamente em um minuto.",
			"loop":    "A verificação continua recomeçando. Tente outro navegador ou envie a referência abaixo ao responsável pelo site.",
			"more":    "Só mais um passo: confirme que você é uma pessoa.",
			"cont":    "Continuar",
			"broken":  "Algo deu errado. Recarregue a página.",
			"ref":     "Referência:",
			"cookies": "Seu navegador está bloqueando cookies, então a verificação não consegue lembrar que você passou. Permita cookies para este site e recarregue a página.",
		}},
	"it": {Lang: "it", Title: "Verifica del browser in corso",
		Lead:        "%s sta verificando che tu sia una persona. Ci vuole un secondo.",
		NoScript:    "Attiva JavaScript per continuare.",
		NoScriptRef: "Se non puoi, invia questo riferimento al proprietario del sito:",
		Imprint:     "Note legali", Privacy: "Privacy",
		Script: map[string]string{
			"failed":  "Non siamo riusciti a verificare il tuo browser. Se succede di nuovo, prova un altro browser o disattiva le estensioni di automazione.",
			"slow":    "Verifica ancora in corso. Sui dispositivi più lenti può richiedere fino a un minuto.",
			"offline": "Impossibile raggiungere il server. Controlla la connessione, poi ricarica la pagina.",
			"stuck":   "Ci sta mettendo troppo. Ricarica la pagina.",
			"busy":    "Il sito è molto trafficato in questo momento. Riprova tra un minuto.",
			"loop":    "La verifica continua a ricominciare. Prova un altro browser o invia il riferimento qui sotto al proprietario del sito.",
			"more":    "Ancora un passaggio: conferma di essere una persona.",
			"cont":    "Continua",
			"broken":  "Si è verificato un errore. Ricarica la pagina.",
			"ref":     "Riferimento:",
			"cookies": "Il browser blocca i cookie, quindi la verifica non può ricordare che l'hai superata. Consenti i cookie per questo sito, poi ricarica la pagina.",
		}},
	"nl": {Lang: "nl", Title: "Je browser wordt gecontroleerd",
		Lead:        "%s controleert of je een mens bent. Dit duurt maar even.",
		NoScript:    "Schakel JavaScript in om door te gaan.",
		NoScriptRef: "Lukt dat niet, stuur de eigenaar van de site dan deze referentie:",
		Imprint:     "Colofon", Privacy: "Privacy",
		Script: map[string]string{
			"failed":  "We konden je browser niet verifiëren. Gebeurt dit vaker, probeer dan een andere browser of schakel automatiseringsextensies uit.",
			"slow":    "Nog bezig met controleren. Op tragere apparaten kan dit tot een minuut duren.",
			"offline": "De server is niet bereikbaar. Controleer je verbinding en laad de pagina opnieuw.",
			"stuck":   "Dit duurt te lang. Laad de pagina opnieuw.",
			"busy":    "Het is nu erg druk op de site. Probeer het over een minuut opnieuw.",
			"loop":    "De controle begint steeds opnieuw. Probeer een andere browser, of stuur de referentie hieronder naar de eigenaar van de site.",
			"more":    "Nog één stap: bevestig dat je een mens bent.",
			"cont":    "Doorgaan",
			"broken":  "Er ging iets mis. Laad de pagina opnieuw.",
			"ref":     "Referentie:",
			"cookies": "Je browser blokkeert cookies, waardoor de controle niet kan onthouden dat je geslaagd bent. Sta cookies toe voor deze site en laad de pagina opnieuw.",
		}},
	"ru": {Lang: "ru", Title: "Проверка браузера",
		Lead:        "%s проверяет, что вы человек. Это займёт секунду.",
		NoScript:    "Чтобы продолжить, включите JavaScript.",
		NoScriptRef: "Если это невозможно, отправьте владельцу сайта этот код:",
		Imprint:     "Выходные данные", Privacy: "Конфиденциальность",
		Script: map[string]string{
			"failed":  "Не удалось проверить ваш браузер. Если это повторяется, попробуйте другой браузер или отключите расширения для автоматизации.",
			"slow":    "Проверка продолжается. На медленных устройствах она может занять до минуты.",
			"offline": "Не удалось связаться с сервером. Проверьте подключение и перезагрузите страницу.",
			"stuck":   "Это занимает слишком много времени. Перезагрузите страницу.",
			"busy":    "Сайт сейчас перегружен. Попробуйте снова через минуту.",
			"loop":    "Проверка постоянно начинается заново. Попробуйте другой браузер или отправьте владельцу сайта код ниже.",
			"more":    "Ещё один шаг: подтвердите, что вы человек.",
			"cont":    "Продолжить",
			"broken":  "Что-то пошло не так. Перезагрузите страницу.",
			"ref":     "Код:",
			"cookies": "Ваш браузер блокирует файлы cookie, поэтому проверка не может запомнить, что вы её прошли. Разрешите cookie для этого сайта и перезагрузите страницу.",
		}},
	"tr": {Lang: "tr", Title: "Tarayıcınız kontrol ediliyor",
		Lead:        "%s, bir insan olduğunuzu doğruluyor. Bu bir saniye sürer.",
		NoScript:    "Devam etmek için lütfen JavaScript'i etkinleştirin.",
		NoScriptRef: "Bunu yapamıyorsanız, site sahibine şu referansı gönderin:",
		Imprint:     "Künye", Privacy: "Gizlilik",
		Script: map[string]string{
			"failed":  "Tarayıcınızı doğrulayamadık. Bu tekrar olursa başka bir tarayıcı deneyin veya otomasyon uzantılarını devre dışı bırakın.",
			"slow":    "Kontrol sürüyor. Daha yavaş cihazlarda bu bir dakikayı bulabilir.",
			"offline": "Sunucuya ulaşılamadı. Bağlantınızı kontrol edin, ardından sayfayı yeniden yükleyin.",
			"stuck":   "Bu çok uzun sürüyor. Lütfen sayfayı yeniden yükleyin.",
			"busy":    "Site şu anda çok yoğun. Lütfen bir dakika sonra tekrar deneyin.",
			"loop":    "Kontrol sürekli baştan başlıyor. Başka bir tarayıcı deneyin veya aşağıdaki referansı site sahibine gönderin.",
			"more":    "Bir adım daha: lütfen bir insan olduğunuzu onaylayın.",
			"cont":    "Devam",
			"broken":  "Bir şeyler ters gitti. Lütfen sayfayı yeniden yükleyin.",
			"ref":     "Referans:",
			"cookies": "Tarayıcınız çerezleri engelliyor, bu yüzden kontrol geçtiğinizi hatırlayamıyor. Bu site için çerezlere izin verin, ardından sayfayı yeniden yükleyin.",
		}},
	"ar": {Lang: "ar", Dir: "rtl", Title: "جارٍ التحقق من متصفحك",
		Lead:        "يتحقق %s من أنك إنسان. يستغرق هذا ثانية واحدة.",
		NoScript:    "يُرجى تفعيل JavaScript للمتابعة.",
		NoScriptRef: "إذا تعذّر ذلك، أرسل هذا الرقم المرجعي إلى مالك الموقع:",
		Imprint:     "بيانات النشر", Privacy: "الخصوصية",
		Script: map[string]string{
			"failed":  "تعذّر التحقق من متصفحك. إذا تكرر ذلك، جرّب متصفحًا آخر أو عطّل إضافات الأتمتة.",
			"slow":    "لا يزال التحقق جاريًا. قد يستغرق ذلك ما يصل إلى دقيقة على الأجهزة الأبطأ.",
			"offline": "تعذّر الوصول إلى الخادم. تحقّق من اتصالك، ثم أعد تحميل الصفحة.",
			"stuck":   "يستغرق هذا وقتًا طويلًا. يُرجى إعادة تحميل الصفحة.",
			"busy":    "الموقع مزدحم جدًا الآن. يُرجى المحاولة مرة أخرى بعد دقيقة.",
			"loop":    "يعود التحقق إلى البداية باستمرار. جرّب متصفحًا آخر، أو أرسل الرقم المرجعي أدناه إلى مالك الموقع.",
			"more":    "خطوة أخرى: يُرجى تأكيد أنك إنسان.",
			"cont":    "متابعة",
			"broken":  "حدث خطأ ما. يُرجى إعادة تحميل الصفحة.",
			"ref":     "الرقم المرجعي:",
			"cookies": "يحظر متصفحك ملفات تعريف الارتباط، لذا لا يمكن للتحقق أن يتذكر أنك اجتزته. اسمح بملفات تعريف الارتباط لهذا الموقع، ثم أعد تحميل الصفحة.",
		}},
	"ja": {Lang: "ja", Title: "ブラウザを確認しています",
		Lead:        "%s が、アクセスしているのが人であることを確認しています。少しだけお待ちください。",
		NoScript:    "続行するには JavaScript を有効にしてください。",
		NoScriptRef: "有効にできない場合は、次の参照番号をサイトの管理者に送ってください:",
		Imprint:     "運営者情報", Privacy: "プライバシー",
		Script: map[string]string{
			"failed":  "ブラウザを確認できませんでした。何度も起きる場合は、別のブラウザを試すか、自動化の拡張機能を無効にしてください。",
			"slow":    "確認中です。処理の遅い端末では最大 1 分かかることがあります。",
			"offline": "サーバーに接続できませんでした。接続を確認してから、ページを再読み込みしてください。",
			"stuck":   "時間がかかりすぎています。ページを再読み込みしてください。",
			"busy":    "サイトが現在大変混み合っています。1 分ほどしてからもう一度お試しください。",
			"loop":    "確認が何度も最初からやり直されています。別のブラウザを試すか、下の参照番号をサイトの管理者に送ってください。",
			"more":    "もう一歩です。人であることを確認してください。",
			"cont":    "続行",
			"broken":  "問題が発生しました。ページを再読み込みしてください。",
			"ref":     "参照番号:",
			"cookies": "ブラウザが Cookie をブロックしているため、確認に合格したことを記録できません。このサイトの Cookie を許可してから、ページを再読み込みしてください。",
		}},
	"zh": {Lang: "zh-CN", Title: "正在检查您的浏览器",
		Lead:        "%s 正在确认您是真人。只需一秒钟。",
		NoScript:    "请启用 JavaScript 以继续。",
		NoScriptRef: "如果无法启用，请将以下参考编号发送给网站所有者：",
		Imprint:     "法律声明", Privacy: "隐私政策",
		Script: map[string]string{
			"failed":  "无法验证您的浏览器。如果问题反复出现，请换用其他浏览器，或停用自动化扩展程序。",
			"slow":    "仍在检查。较慢的设备最多可能需要一分钟。",
			"offline": "无法连接到服务器。请检查网络连接，然后重新加载页面。",
			"stuck":   "耗时过长。请重新加载页面。",
			"busy":    "网站当前非常繁忙。请在一分钟后重试。",
			"loop":    "检查不断重新开始。请换用其他浏览器，或将下面的参考编号发送给网站所有者。",
			"more":    "还差一步：请确认您是真人。",
			"cont":    "继续",
			"broken":  "出了点问题。请重新加载页面。",
			"ref":     "参考编号：",
			"cookies": "您的浏览器阻止了 Cookie，因此无法记住您已通过检查。请允许此网站使用 Cookie，然后重新加载页面。",
		}},
}

// TextFor picks the visitor's most preferred language we have from an
// Accept-Language header, else English. Chinese is Simplified, so
// Traditional-script tags fall through to the next choice.
func TextFor(acceptLanguage string) Text {
	type pref struct {
		tag string
		q   float64
	}
	var prefs []pref
	for _, part := range strings.Split(acceptLanguage, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" && q > 0 {
			prefs = append(prefs, pref{tag, q})
		}
		if len(prefs) == 16 {
			break
		}
	}
	sort.SliceStable(prefs, func(i, j int) bool { return prefs[i].q > prefs[j].q })
	for _, p := range prefs {
		primary, rest, _ := strings.Cut(p.tag, "-")
		if primary == "zh" && (strings.Contains(rest, "hant") || rest == "tw" || rest == "hk" || rest == "mo") {
			continue
		}
		if t, ok := texts[primary]; ok {
			return withDir(t)
		}
	}
	return withDir(texts["en"])
}

func withDir(t Text) Text {
	if t.Dir == "" {
		t.Dir = "ltr"
	}
	return t
}
