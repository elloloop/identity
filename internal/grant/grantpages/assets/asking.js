// The walk from a program's request to the person's answer. begin reads the request, by its id or by a typed code, and
// everything after that is the same for both.
const asking = (() => {
  const {
    Lapsed, MORE_PROOF, Refused, again, arrive, ask, attempt, call, dress, el, fail, forget, mark, now, person, sentence, signedIn, signIn, step,
    wear, whomToAsk,
  } = prove;

  // How often in a row the service may say that the request changed before the page says so.
  const MOST_CHANGES = 3;

  // How long the main button holds still once it is there to be pressed.
  const STILL_MS = 1000;

  // Schemes that mean something to a browser, and so are never a program's own.
  const NOT_ITS_OWN = /^(https?|javascript|data|file|filesystem|blob|about|vbscript|wss?|ftp|mailto|tel|sms|intent|view-source|chrome|resource|jar|moz|android)(:|-)|^ms-/i;

  // What the choices look like. The page's own style makes every input as wide as the page.
  const STYLE = `
.asks { display: grid; gap: 16px; }
.asks > * { margin: 0; min-width: 0; }
.asks + .wrong { margin-top: 16px; }
.program { display: flex; align-items: center; gap: 12px; }
.program strong { display: block; font-size: 1.25rem; line-height: 1.3; }
.program small, .choice small { display: block; color: var(--muted); font-size: 0.875rem; }
.care { padding: 10px 12px; border: 1px solid var(--line-strong); border-inline-start-width: 4px; border-radius: 7px; }
.care > * + * { margin-top: 8px; }
.asks fieldset { padding: 0; border: 0; }
.asks legend { padding: 0; font-weight: 600; }
.choice { display: flex; align-items: flex-start; gap: 12px; padding: 10px 0; font-weight: 400; cursor: pointer; }
.choice > span { min-width: 0; }
.choice input { flex: none; width: 24px; height: 24px; min-height: 0; margin: 0; padding: 0; accent-color: var(--accent); }
.asks select {
  width: 100%;
  min-height: 46px;
  padding: 9px 12px;
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--line-strong);
  border-radius: 7px;
  font: inherit;
}
.asks select:focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }
button[aria-disabled="true"] { opacity: 0.6; cursor: default; }
`;
  document.head.append(el('style', {}, STYLE));

  // Over says that the request can no longer be answered.
  class Over extends Error {}

  // Back says that the person wants to see the request once more.
  class Back extends Error {}

  let runsOut = 0;    // The timer that fires when the request does.
  let opened = null;  // The request once it was read. From then on it is this account's, and no other is told of it.
  let notice = '';    // Why the person sees the request again, where they did not ask to.
  // What the person chose, so that it is still chosen after a step that they had to go through for it.
  const picked = { tenantId: undefined, actsAsUserId: '', seconds: undefined, without: new Set() };

  const another = {
    label: 'Use another account', kind: 'link',
    work: () => {
      if (opened) throw new Over('Only the account that opened a request can answer it');
      throw new Lapsed('');
    },
  };

  const back = {
    label: 'Go back', kind: 'link',
    work: () => {
      throw new Back();
    },
  };

  const idOf = (place) => place.tenant?.tenantId || '';

  // over is the page of a request that cannot be answered any more. The program is not told, so it has to ask again.
  async function over(why) {
    clearTimeout(runsOut);
    forget();
    await ask({
      title: 'This request is over',
      lead: [why ? sentence(why) : 'It was open for too long. The program was not let in.', 'Go back to the program and start again there.'],
    });
  }

  // read asks the service for the request, by {requestId} or by {code}. A code that is wrong is said on the screen where
  // it was typed. MORE_PROOF is Lapsed; not found, and what cannot be answered any more, is Over.
  async function read(by) {
    try {
      const asked = await call('GetAskingProgram', by);
      opened = { requestId: asked.requestId };
      return asked;
    } catch (err) {
      if (!(err instanceof Refused)) throw err;
      if (err.details.includes(MORE_PROOF)) throw new Lapsed('Sign in again to see what the program asks for.');
      if (err.code === 'failed_precondition') throw new Over(err.message);
      if (!by.code && ['not_found', 'invalid_argument'].includes(err.code)) throw new Over(err.message);
      throw err;
    }
  }

  // watch ends the page when the request runs out while it is open.
  function watch(untilText) {
    clearTimeout(runsOut);
    const left = Date.parse(untilText || '') - now();
    if (left > 0) runsOut = setTimeout(() => over('').catch(fail), left);
  }

  // signedInAs says which account it is about, where the service said how it is known.
  function signedInAs() { return person() && 'You are signed in as ' + person() + '.'; }

  // nowhere is the page of somebody for whom the program can act nowhere. It does not say which program asks, as the
  // service did not either: a stranger's words are not shown to somebody they cannot be for.
  function nowhere(asked) {
    return ask({
      title: 'You cannot let this program in',
      lead: ['It may work neither in your own space nor in a company you belong to.', whomToAsk(asked.look || {}), signedInAs()],
      others: [another],
    });
  }

  // choice is a box to tick, or one of several of which one is chosen.
  function choice(kind, name, chosen, change, label, more) {
    return el('label', { class: 'choice' },
      el('input', { type: kind, name, checked: chosen, change }),
      el('span', {}, el('span', { dir: 'auto' }, label), more && el('small', {}, more)));
  }

  // list is one choice out of several, or a line that says the only one there is.
  function list(id, label, choices, chosen, change) {
    if (choices.length === 1) return el('p', {}, label + ' ', el('strong', {}, choices[0].words));
    const options = choices.map((one, index) => el('option', { value: index, selected: one === chosen }, one.words));
    const select = el('select', { id, change: () => change(choices[select.value]) }, options);
    return el('div', { class: 'field' }, el('label', { for: id }, label), select);
  }

  // hold keeps a button still for a moment, now and whenever the window comes to the front, so that a key or a click
  // that was meant for another window says no yes. The button can be reached meanwhile, and says that it is not ready.
  function hold(button) {
    let timer = 0;
    const still = () => {
      clearTimeout(timer);
      if (!button.isConnected) {
        removeEventListener('focus', still);
        return;
      }
      button.setAttribute('aria-disabled', 'true');
      timer = setTimeout(() => button.removeAttribute('aria-disabled'), STILL_MS);
    };
    // On the way down, so that the button's own work never hears of it.
    button.parentElement.addEventListener('click', (event) => {
      if (button.contains(event.target) && button.hasAttribute('aria-disabled')) event.stopPropagation();
    }, true);
    addEventListener('focus', still);
    still();
  }

  // about says which program asks, how much of that is checked, for whom, where the answer goes, and when to stop.
  function about(asked) {
    const { program = {}, service = {} } = asked;
    const name = words.who(program);
    const to = words.whither(asked, now());
    const checked = !name.warning;
    return [
      notice && el('p', { class: 'care' }, notice),
      el('div', { class: 'program' },
        checked && mark(program.logoUrl),
        el('div', {}, el('strong', { dir: 'auto' }, name.shown), checked && program.host && el('small', {}, program.host))),
      el('p', {}, 'It wants to act for you in ', el('strong', { dir: 'auto' }, service.name || service.resource), '.'),
      name.warning && el('div', { class: 'care' }, el('p', {}, name.quoted), el('p', {}, name.warning)),
      signedInAs() && el('p', {}, signedInAs()),
      el('p', {}, to.goes),
      to.stop && el('p', { class: 'care' }, to.stop),
    ];
  }

  // things are the boxes of what a program may do in a place, all of them ticked but those the person took away.
  function things(service, place) {
    const may = words.may(service, place);
    const box = ({ scope, label }) => choice('checkbox', scope, !picked.without.has(scope), (event) => {
      if (event.target.checked) picked.without.delete(scope);
      else picked.without.add(scope);
    }, label);
    const group = (title, some) => some.length > 0 && el('fieldset', {}, el('legend', {}, title), some.map(box));
    return [group('What it may do', may.reads), group('What it may change', may.changes), may.missing && el('p', {}, may.missing)];
  }

  // choose is the page itself. From the top: which program (words.who, with its mark only for an app and a vouched one),
  // the account that is signed in, where the answer goes and when to stop (words.whither); then where it acts, as a
  // choice where there is more than one place, an open one chosen before any other; as whom, where there is a choice; what
  // it may do, each with its box, all of them ticked, those that change something apart and after the others; how long; and
  // the buttons "Allow", "Not now" and "Use another account". "Allow" never has the keyboard when the page opens, and
  // does nothing in the first second, so that a key that was meant for another window says no yes.
  //
  // A place that is not open yet says what it lacks (words.standing) and has its own button in the place of "Allow".
  // It returns what was pressed, with the place, the scopes, the identity and the seconds that were chosen.
  function choose(asked) {
    const { service = {}, places } = asked;
    let place = places.find((one) => idOf(one) === picked.tenantId) || places.find((one) => one.state === words.STATE.open) || places[0];
    const inPlace = el('div', { class: 'asks' });
    const main = el('span');
    const chosen = (press) => {
      picked.tenantId = idOf(place);
      return { press, place, scopes: scopes(), actsAsUserId: picked.actsAsUserId, seconds: picked.seconds };
    };
    const scopes = () => {
      const { reads, changes } = words.may(service, place);
      return [...reads, ...changes].map((one) => one.scope).filter((scope) => !picked.without.has(scope));
    };

    const press = () => {
      switch (place.state) {
        case words.STATE.open:
          if (!scopes().length) throw new Refused('Tick at least one thing that it may do, or choose Not now');
          return chosen('yes');
        case words.STATE.moreProof: return chosen('prove');
        default: return chosen('askAdmin');
      }
    };

    // draw writes what depends on the place that is chosen.
    const draw = () => {
      const may = place.state === words.STATE.open || (place.state === words.STATE.moreProof && Boolean(place.steps?.length));
      const actors = words.whose(place);
      const actor = actors.find((one) => one.userId === picked.actsAsUserId) || actors[0];
      picked.actsAsUserId = actor.userId;
      const lengths = words.lasting(place.longestSeconds);
      const length = lengths.find((one) => one.seconds === picked.seconds) || lengths[lengths.length - 1];
      picked.seconds = length.seconds;
      inPlace.replaceChildren(...(may ? [
        actors.length > 1 && list('as', 'As whom?', actors, actor, (one) => { picked.actsAsUserId = one.userId; }),
        ...things(service, place),
        list('lasts', 'For how long?', lengths, length, (one) => { picked.seconds = one.seconds; }),
        el('p', { class: 'quiet' }, 'You can end it earlier in your account at any time. Nothing happens before you choose Allow.'),
      ] : []).filter(Boolean));
      inPlace.hidden = !may;
      const button = main.parentElement;
      main.textContent = place.state === words.STATE.open ? 'Allow' : may ? 'Show that it is you' : 'Ask an admin';
      button.hidden = !may && place.state !== words.STATE.askAdmin;
    };

    const several = places.length > 1;
    const which = several
      ? el('fieldset', {}, el('legend', {}, 'Where may it act?'), places.map((one) => choice('radio', 'place', one === place, () => {
        place = one;
        draw();
      }, words.where(one), [one.tenant?.domain, words.standing(one)].filter(Boolean).join('. '))))
      : [el('p', {}, 'Where: ', el('strong', { dir: 'auto' }, words.where(place))), words.standing(place) && el('p', {}, words.standing(place))];

    const pressed = ask({
      title: 'Let this program act for you?',
      lead: [el('div', { class: 'asks' }, about(asked), which, inPlace)],
      others: [
        { label: main, kind: 'primary', work: press },
        { label: 'Not now', work: () => chosen('no') },
        another,
      ],
    });
    notice = '';
    draw();
    hold(main.parentElement);
    document.getElementById('title').focus(); // The page is read from its top, and not from its first box.
    return pressed;
  }

  // askAdmin takes a sentence for the admins and sends it (AskTenantForProgram), and says that they will be mailed the
  // answer. The request itself runs out meanwhile; the program is started again then.
  async function askAdmin(asked, place) {
    const company = words.where(place);
    const note = el('input', { id: 'note', name: 'note', type: 'text', maxlength: 500, 'aria-describedby': 'about' });
    await ask({
      title: 'Ask an admin',
      lead: ['We tell the admins of ' + company + ' that you want to use this program, and send them what you write here.'],
      fields: [el('div', { class: 'field' }, el('label', { for: 'note' }, 'What do you want to use it for? You may leave this empty.'), note)],
      submit: 'Send',
      work: () => call('AskTenantForProgram', { requestId: asked.requestId, tenantId: idOf(place), note: note.value.trim() }),
      others: [back],
    });
    picked.tenantId = undefined; // Nothing can be done there for now, so another place is chosen first.
    clearTimeout(runsOut); // What is said here is still true when the request has run out.
    return ask({
      title: 'We asked the admins',
      lead: ['We mail you their answer. Once they allow the program, go back to it and start again there.', 'You can close this page.'],
      others: asked.places.length > 1 ? [back] : [],
    });
  }

  // answer sends the person's word (AnswerProgram) and leaves for the program. It returns 'changed' where the request has
  // to be read again: the service says ABORTED, or a door closed meanwhile.
  async function answer(asked, chosen) {
    const said = { requestId: asked.requestId, expectedRevision: asked.revision, yes: chosen.press === 'yes' };
    if (said.yes) {
      Object.assign(said, { tenantId: idOf(chosen.place), actsAsUserId: chosen.actsAsUserId, scopes: chosen.scopes });
      if (chosen.seconds) said.endsAt = new Date(now() + chosen.seconds * 1000).toISOString();
    }
    clearTimeout(runsOut); // From here on the service says whether it was in time.
    let address;
    try {
      address = (await call('AnswerProgram', said)).redirectUri;
    } catch (err) {
      if (!(err instanceof Refused)) throw err;
      if (err.code === 'not_found') throw new Over(err.message);
      if (!['aborted', 'failed_precondition', 'permission_denied'].includes(err.code)) throw err;
      notice = err.code === 'aborted' ? 'Something changed while this page was open. Read it once more.' : sentence(err.message);
      return 'changed';
    }
    return leave(address);
  }

  // leave sends the browser to the address that the answer gave: https, http to this computer by its number or as
  // localhost, or a scheme that is a program's own. Any other is a fault. With a scheme of its own the page stays, so it
  // then says that this window can be closed, with a link to try once more.
  //
  // Without an address the program shows a code: the page says to go back to the other screen.
  function leave(address) {
    if (!address) {
      return ask({ title: 'Go back to the other screen', lead: ['The program there hears your answer by itself. You can close this page.'] });
    }
    const url = new URL(address);
    const near = ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname);
    const web = url.protocol === 'https:' || (url.protocol === 'http:' && near);
    if (url.username || url.password || (!web && NOT_ITS_OWN.test(url.protocol))) {
      throw new Error('the answer goes to an address that no program can have');
    }
    location.assign(url.href);
    if (web) return new Promise(() => {}); // The next page takes this one's place.
    return ask({
      title: 'Go back to the program',
      lead: [
        'It has your answer. You can close this page.',
        el('p', {}, 'Did nothing open? ', el('a', { href: url.href }, 'Try once more'), '.'),
      ],
    });
  }

  // lacksName says whether the program is shut out of every place for want of a name. A place says only that the program
  // is not let in, so the account is read where all of them say so.
  async function lacksName(places) {
    if (!words.shut(places)) return false;
    const read = await attempt('Reading your account', () => call('GetCurrentUser', {}), another);
    return words.nameless(read.user || {});
  }

  // askName takes a name for the account (UpdateProfile). The request is then read again, and each place says how it
  // stands with a name.
  function askName() {
    const name = el('input', { id: 'name', name: 'name', type: 'text', autocomplete: 'name', 'aria-describedby': 'about' });
    return ask({
      title: 'Add your name',
      lead: ['Your account has no name yet. A program can act for you only once it has one.', signedInAs()],
      fields: [el('div', { class: 'field' }, el('label', { for: 'name' }, 'Your name'), name)],
      submit: 'Save',
      work: async () => {
        if (!name.value.trim()) throw new Refused('Type your name');
        await call('UpdateProfile', { name: name.value.trim() });
        return 'named';
      },
      others: [{ label: 'Not now', work: () => 'no' }, another],
    });
  }

  // judge shows the request and does what the person pressed. It returns 'changed' where nothing came of it.
  async function judge(asked) {
    if (!asked.places?.length) return nowhere(asked);
    if (await lacksName(asked.places)) {
      if (await askName() === 'named') return 'changed';
      return attempt('Telling the program', () => answer(asked, { press: 'no' }), back);
    }
    const chosen = await choose(asked);
    const { place } = chosen;
    switch (chosen.press) {
      case 'prove':
        return step(place.steps[0].anyOf || [], { title: 'One more step', lead: [words.standing(place)], others: [back] });
      case 'askAdmin':
        return askAdmin(asked, place);
      default:
        return attempt(chosen.press === 'yes' ? 'Letting the program in' : 'Telling the program', () => answer(asked, chosen), back);
    }
  }

  // open takes somebody who is signed in from the request to the answer, and reads it again after every step.
  async function open(by) {
    let changes = 0;
    for (;;) {
      const from = opened || by;
      const asked = from.type ? await from.type() : await attempt('Reading what the program asks for', () => read(from), another);
      wear(asked.look);
      watch(asked.expiresAt);
      try {
        changes = await judge(asked) === 'changed' ? changes + 1 : 0;
      } catch (err) {
        if (!(err instanceof Back)) throw err;
      }
      if (changes >= MOST_CHANGES) throw new Over('What may be allowed there is being changed just now');
    }
  }

  // begin starts over whenever the session is not enough, or the person wants another account. first is what the page
  // begins with: it returns by, or nothing where nobody sent the person here. It is asked before anything else, as it
  // takes out of the address what a sign-in elsewhere brought back.
  async function begin(first) {
    const by = first();
    await dress();
    if (!by) {
      await over('No program sent you here, or the sign-in took too long');
      return;
    }
    for (;;) {
      try {
        if (!signedIn()) await signIn();
        await open(by);
      } catch (err) {
        if (err instanceof Over) {
          await over(err.message);
          return;
        }
        if (!(err instanceof Lapsed)) throw err;
        clearTimeout(runsOut);
        forget();
        again(err.message);
      }
    }
  }

  // typed is the way in by a code. type is the screen where it is typed, once somebody is signed in; it returns the
  // request. Upper and lower case, spaces and "-" make no difference.
  function typed() {
    return {
      type: () => {
        const code = el('input', {
          id: 'code', name: 'code', type: 'text', class: 'code', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false',
          'aria-describedby': 'about',
        });
        return ask({
          title: 'Type the code',
          lead: ['Type the code that a program shows on your other screen. If somebody sent you a code, stop and close this page: they want to use your account.'],
          fields: [el('div', { class: 'field' }, el('label', { for: 'code' }, 'Code'), code)],
          submit: 'Continue',
          work: () => {
            if (!code.value.trim()) throw new Refused('Type the code');
            return read({ code: code.value.trim() });
          },
          others: [another],
        });
      },
    };
  }

  return Object.freeze({ begin, typed, arrive, fail });
})();
