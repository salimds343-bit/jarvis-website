(function () {
  'use strict';

  /* Анимация открытия сайта (зажигание ядра J.A.R.V.I.S. · SK SALIM) */
  (function runSiteIntro() {
    var intro = document.getElementById('siteIntro');
    if (!intro) return;
    var bar = document.getElementById('introBarFill');
    var pct = document.getElementById('introPct');
    var st = document.getElementById('introStatus');
    document.body.classList.add('intro-lock');
    var closed = false, rafId = 0;
    var closeIntro = function () {
      if (closed) return;
      closed = true;
      if (rafId) cancelAnimationFrame(rafId);
      if (bar) bar.style.transform = 'scaleX(1)';
      if (pct) pct.textContent = '100%';
      if (st) st.textContent = 'ЯДРО АКТИВНО · SK SALIM';
      intro.classList.add('done');
      document.body.classList.remove('intro-lock');
      setTimeout(function () { intro.style.display = 'none'; }, 620);
    };
    intro.addEventListener('click', closeIntro);
    var t0 = performance.now(), dur = 1450;
    var step = function (now) {
      if (closed) return;
      var k = Math.min(1, (now - t0) / dur);
      var eased = 1 - Math.pow(1 - k, 2.4);
      if (bar) bar.style.transform = 'scaleX(' + eased.toFixed(4) + ')';
      if (pct) pct.textContent = Math.round(eased * 100) + '%';
      if (st) {
        if (k > 0.72) st.textContent = 'СИСТЕМЫ ГОТОВЫ · SK SALIM';
        else if (k > 0.35) st.textContent = 'ЗАГРУЗКА МОДУЛЕЙ J.A.R.V.I.S.…';
      }
      if (k < 1) rafId = requestAnimationFrame(step);
      else setTimeout(closeIntro, 220);
    };
    rafId = requestAnimationFrame(step);
  })();

  /* Строгий белый список 14 живых демо-клипов (защита от path traversal и инъекций) */
  var ALLOWED_VOICES = Object.freeze({
    creator_sksalim: true,
    diag_ok: true,
    dice6: true,
    fact3: true,
    game_mode: true,
    joke1: true,
    long_rest: true,
    long_work: true,
    praise: true,
    screenshot: true,
    sec_day: true,
    tab_closed: true,
    welcome: true,
    work_mode_open: true
  });

  var audio = null;
  var toastTimer = null;
  var frame = document.getElementById('demoFrame');
  var statusTxt = document.getElementById('demoStatusTxt');
  var chat = document.getElementById('demoChat');
  var toast = document.getElementById('siteToast');

  function showToast(msg) {
    if (!toast) return;
    toast.textContent = String(msg || '');
    toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toast.classList.remove('show');
    }, 2800);
  }

  function renderChatPair(userText, jarvisText) {
    if (!chat) return;
    while (chat.firstChild) chat.removeChild(chat.firstChild);
    var bu = document.createElement('div');
    bu.className = 'bubble u';
    bu.textContent = String(userText || '');
    var bj = document.createElement('div');
    bj.className = 'bubble j';
    bj.textContent = String(jarvisText || '');
    chat.appendChild(bu);
    chat.appendChild(bj);
  }

  function playVoice(key, userText, jarvisText) {
    if (!Object.prototype.hasOwnProperty.call(ALLOWED_VOICES, key)) return;
    if (audio) {
      try { audio.pause(); audio.currentTime = 0; } catch (e) {}
      audio = null;
    }
    if (userText && jarvisText) {
      renderChatPair(userText, jarvisText);
    }
    if (frame) frame.classList.add('talking');
    if (statusTxt) statusTxt.textContent = 'Джарвис говорит…';

    var finish = function () {
      if (frame) frame.classList.remove('talking');
      if (statusTxt) statusTxt.textContent = 'Слушаю вас';
    };

    var a = new Audio('assets/voices/' + key + '.mp3?v=812');
    a.volume = 0.85;
    a.preload = 'auto';
    audio = a;
    a.onended = finish;
    a.onerror = function () {
      finish();
      showToast('Не удалось воспроизвести аудио — проверьте звук браузера');
    };
    var pr = a.play();
    if (pr && pr.catch) {
      pr.catch(function () {
        finish();
        showToast('Нажмите ещё раз, чтобы браузер разрешил звук');
      });
    }
  }

  // Сценарии в главном макете Hero (синхронный запуск звука в клике — 100% работает во всех браузерах!)
  var scBtns = document.querySelectorAll('.scBtn');
  scBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      scBtns.forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      playVoice(
        btn.getAttribute('data-key'),
        btn.getAttribute('data-u'),
        btn.getAttribute('data-j')
      );
    });
  });

  var orbBtn = document.getElementById('demoOrbBtn');
  if (orbBtn) {
    orbBtn.addEventListener('click', function () {
      playVoice('welcome', 'Джарвис!', 'Добро пожаловать домой, сэр.');
    });
  }

  var heroDemoBtn = document.getElementById('heroDemoBtn');
  if (heroDemoBtn) {
    heroDemoBtn.addEventListener('click', function () {
      playVoice('diag_ok', 'Джарвис, диагностика ПК', 'Анализирую. Ядро в норме, система готова к играм и тяжёлым задачам, сэр.');
    });
  }

  // Интерактивные команды по категориям (каждая кнопка играет свой собственный живой аудиоклип!)
  var COMMANDS = {
    pc: [
      { q: '«Джарвис, режим работы»', desc: 'Закрывает лишние вкладки браузера и запускает ваши рабочие приложения', key: 'work_mode_open', reply: 'Режим работы активирован, сэр. Закрываю лишние вкладки и открываю ваши рабочие приложения.' },
      { q: '«Какая температура?»', desc: 'Озвучивает реальные °C процессора, видеокарты и нагрузку живым голосом', key: 'diag_ok', reply: 'Анализирую. Ядро в норме, система готова к играм и тяжёлым задачам, сэр.' },
      { q: '«Сделай скриншот»', desc: 'Мгновенно сохраняет снимок экрана в папку Изображения', key: 'screenshot', reply: 'Снимок экрана сохранён, сэр.' },
      { q: '«Игровой режим»', desc: 'Активирует боевой режим живым голосом Джарвиса', key: 'game_mode', reply: 'Игровой режим активирован. Максимум производительности, сэр.' }
    ],
    scenes: [
      { q: 'Через 2 часа работы за ПК', desc: 'Автоматически ставит ролик на паузу и мягко предлагает сделать перерыв', key: 'long_work', reply: 'Сэр, вы уже долго работаете. Может, сделать перерыв?' },
      { q: 'При долгом отдыхе', desc: 'Напоминает вернуться к делам, если вы долго отдыхаете', key: 'long_rest', reply: 'Сэр, вы уже долго отдыхаете. Не хотите поработать?' },
      { q: '«Сколько секунд в сутках?»', desc: 'Фирменный ответ с сухим британским юмором', key: 'sec_day', reply: 'Восемьдесят шесть тысяч четыреста, сэр. Три из них ушли на этот вопрос.' },
      { q: '«Закрой вкладку»', desc: 'Управляет вкладками браузера голосом', key: 'tab_closed', reply: 'Вкладка закрыта, сэр.' }
    ],
    fun: [
      { q: '«Молодец, Джарвис»', desc: '33 разных благодарности без повторов подряд', key: 'praise', reply: 'Стараюсь для вас, сэр.' },
      { q: '«Кто твой создатель?»', desc: 'Персональная подпись владельца', key: 'creator_sksalim', reply: 'Мой создатель — SK SALIM.' },
      { q: '«Брось кубик»', desc: 'Выбрасывает случайное число от 1 до 6 живым голосом', key: 'dice6', reply: 'Шестёрка! Максимальный бросок, сэр.' },
      { q: '«Расскажи интересный факт»', desc: '30 интересных фактов и 35 шуток без повторов', key: 'fact3', reply: 'Интересный факт, сэр: на Венере день длится дольше, чем целый год.' }
    ]
  };

  var cmdPanel = document.getElementById('cmdPanel');
  var cmdTabs = document.querySelectorAll('.cmdTab');

  function renderCommands(cat) {
    if (!cmdPanel) return;
    var list = Object.prototype.hasOwnProperty.call(COMMANDS, cat) ? COMMANDS[cat] : COMMANDS.pc;
    while (cmdPanel.firstChild) cmdPanel.removeChild(cmdPanel.firstChild);
    list.forEach(function (item) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'cmdItem';
      var wrap = document.createElement('div');
      var b = document.createElement('b');
      b.textContent = item.q;
      var sm = document.createElement('small');
      sm.textContent = item.desc;
      wrap.appendChild(b);
      wrap.appendChild(sm);
      var play = document.createElement('span');
      play.className = 'cmdPlay';
      play.textContent = '▶';
      btn.appendChild(wrap);
      btn.appendChild(play);
      btn.addEventListener('click', function () {
        playVoice(item.key, item.q.replace(/[«»]/g, ''), item.reply);
        showToast('J.A.R.V.I.S.: ' + item.reply);
      });
      cmdPanel.appendChild(btn);
    });
  }

  cmdTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      cmdTabs.forEach(function (t) { t.classList.remove('active'); });
      tab.classList.add('active');
      renderCommands(tab.getAttribute('data-cat'));
    });
  });
  renderCommands('pc');

  /* Форма «Сообщите об ошибках нам» (защита от ботов и спама) */
  var bugForm = document.getElementById('bugForm');
  var bugStatus = document.getElementById('bugStatus');
  var bugSubmitBtn = document.getElementById('bugSubmitBtn');
  if (bugForm) {
    bugForm.addEventListener('submit', function (e) {
      e.preventDefault();
      var contactEl = document.getElementById('bugContact');
      var platformEl = document.getElementById('bugPlatform');
      var msgEl = document.getElementById('bugMessage');
      var trapEl = document.getElementById('bugTrap');
      var msg = msgEl ? msgEl.value.trim() : '';
      if (msg.length < 5) {
        if (bugStatus) {
          bugStatus.textContent = 'Опишите ошибку чуть подробнее (от 5 символов).';
          bugStatus.className = 'bugStatus err';
        }
        return;
      }
      if (bugSubmitBtn) bugSubmitBtn.disabled = true;
      if (bugStatus) {
        bugStatus.textContent = 'Отправка…';
        bugStatus.className = 'bugStatus';
      }
      fetch('/api/bug-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contact: contactEl ? contactEl.value.trim() : '',
          platform: platformEl ? platformEl.value : 'Windows x64',
          message: msg,
          website_url: trapEl ? trapEl.value : ''
        })
      }).then(function (r) {
        return r.json().then(function (d) { return { ok: r.ok, status: r.status, data: d }; });
      }).then(function (res) {
        if (res.ok && res.data && res.data.ok) {
          bugForm.reset();
          if (bugStatus) {
            bugStatus.textContent = 'Спасибо! Отчёт об ошибке отправлен команде SK SALIM.';
            bugStatus.className = 'bugStatus ok';
          }
          showToast('Отчёт об ошибке успешно отправлен!');
        } else if (res.status === 429) {
          if (bugStatus) {
            bugStatus.textContent = 'Слишком много отправок. Подождите несколько минут.';
            bugStatus.className = 'bugStatus err';
          }
        } else {
          if (bugStatus) {
            bugStatus.textContent = (res.data && res.data.error) || 'Не удалось отправить отчёт.';
            bugStatus.className = 'bugStatus err';
          }
        }
      }).catch(function () {
        if (bugStatus) {
          bugStatus.textContent = 'Ошибка соединения с сервером. Попробуйте ещё раз.';
          bugStatus.className = 'bugStatus err';
        }
      }).finally(function () {
        if (bugSubmitBtn) bugSubmitBtn.disabled = false;
      });
    });
  }

  // Плавное появление блоков при прокрутке
  var revEls = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) {
          e.target.classList.add('in');
          io.unobserve(e.target);
        }
      });
    }, { threshold: 0.12 });
    revEls.forEach(function (el) { io.observe(el); });
  } else {
    revEls.forEach(function (el) { el.classList.add('in'); });
  }
})();
