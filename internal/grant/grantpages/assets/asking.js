// The walk from a program's request to the person's answer. begin reads the request, by its id or by a typed code, and
// everything after that is the same for both.
const asking = (() => {
  const {
    Lapsed, MORE_PROOF, Refused, again, arrive, ask, attempt, badge, call, called, care, dress, el, fail, forget, glyph, labeled, now,
    sentence, show, signedIn, signIn, stay, step, wear, whomToAsk,
  } = prove;

  // How often in a row the service may say that the request changed before the page says so.
  const MOST_CHANGES = 3;

  // How long the main button holds still once it is there to be pressed.
  const STILL_MS = 1000;

  // Schemes that mean something to a browser, and so are never a program's own.
  const NOT_ITS_OWN = /^(https?|javascript|data|file|filesystem|blob|about|vbscript|wss?|ftp|mailto|tel|sms|intent|view-source|chrome|resource|jar|moz|android)(:|-)|^ms-/i;

  // Over says that the request can no longer be answered.
  class Over extends Error {}

  // Back says that the person wants to see the request once more.
  class Back extends Error {}

  let runsOut = 0;    // The timer that fires when the request does.
  let opened = null;  // The request once it was read. From then on it is this account's, and no other is told of it.
  let notice = '';    // Why the person sees the request again, where they did not ask to.
  let program = 'the program';  // What the program is called, once it was shown.
  let sign = () => null;  // The badge of the program, once it was shown.
  let ending = '';    // How the person ends it, once it was shown.
  // What the person chose, so that it is still chosen after a step that they had to go through for it.
  const picked = { tenantId: undefined, actsAsUserId: '', seconds: undefined, without: new Set(), exact: false };

  const another = {
    kind: 'account',
    work: () => {
      if (opened) throw new Over('Only the account that opened a request can answer it');
      throw new Lapsed('');
    },
  };

  const back = {
    label: 'Go back', kind: 'second',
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
      lead: [why ? sentence(why) : 'It was open for too long, so nothing was connected.'],
      body: ['Go back to the program and start again there.'],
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
      if (!by.code && err.code === 'not_found') throw new Over('It was answered already, it ran out, or another account opened it');
      if (!by.code && err.code === 'invalid_argument') throw new Over(err.message);
      throw err;
    }
  }

  // watch ends the page when the request runs out while it is open.
  function watch(untilText) {
    clearTimeout(runsOut);
    const left = Date.parse(untilText || '') - now();
    if (left > 0) runsOut = setTimeout(() => over('').catch(fail), left);
  }

  // nowhere is the page of somebody for whom the program can act nowhere. It does not say which program asks, as the
  // service did not either: a stranger's words are not shown to somebody they cannot be for.
  function nowhere(asked) {
    return ask({
      title: 'You cannot connect this program',
      lead: ['It is not allowed in your own space, nor in a company you belong to.'],
      body: [whomToAsk(asked.look || {}), 'If you have another account, use that one.'],
      others: [another],
    });
  }

  // option is a place to choose, or the only one there is.
  function option(place, chosen, change) {
    const standing = change && words.standing(place);
    return el(change ? 'label' : 'div', { class: 'line' },
      change
        ? el('input', { class: 'tick', type: 'radio', name: 'place', checked: chosen, change })
        : badge(words.where(place), place.tenant ? { logo: place.tenant.logoUrl } : { instead: glyph('person') }),
      el('span', { dir: 'auto' }, words.where(place), ' ', el('small', {}, words.beside(place)), standing && el('small', { class: 'standing' }, standing)));
  }

  // list is one choice out of several.
  function list(id, label, choices, chosen, change) {
    const options = choices.map((one, index) => el('option', { value: index, selected: one === chosen }, one.words));
    const select = el('select', { id, change: () => change(choices[select.value]) }, options);
    return el('div', { class: 'pair' }, el('label', { for: id }, label), el('span', {}, select, glyph('down')));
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

  // badgeOf stands for the program. Only one that somebody here answers for is shown by its own mark, one that is known by
  // its address by the first letter of that, and one of which nothing is checked by no letter.
  function badgeOf({ logoUrl }, who) {
    if (!who.vouched && !who.host) return badge('?');
    return badge(/[\p{L}\p{N}]/u.exec(who.name)?.[0], { logo: who.vouched ? logoUrl : '' });
  }

  // heading is what stands over a group: what it is about, and what is to be known of it.
  function heading(tag, title, only) {
    return el(tag, { class: 'group' }, el('span', { class: 'over' }, title, only && el('small', {}, only)));
  }

  // exact lists what the service itself calls the things that are asked for, for whoever wants to know to the letter.
  function exact(some) {
    return some.length > 0 && el('details', { open: picked.exact, toggle: (event) => { picked.exact = event.target.open; } },
      el('summary', { click: () => stay(true) }, 'Details'),
      el('p', {}, 'The exact names of what it asks for:'),
      el('ul', {}, some.map((one) => el('li', {}, el('bdi', {}, one.scope)))));
  }

  // things are the boxes of what a program may do in a place, all of them ticked but those the person took away. Every one
  // is on the page, as what nobody saw nobody allowed, and over each group stands how many there are.
  function things(service, place) {
    const may = words.may(service, place);
    const item = ({ scope, label }) => el('label', { class: 'line' },
      el('input', {
        class: 'tick', type: 'checkbox', name: scope, checked: !picked.without.has(scope),
        change: (event) => {
          if (event.target.checked) picked.without.delete(scope);
          else picked.without.add(scope);
        },
      }),
      el('span', { dir: 'auto' }, label));
    const group = (title, some) => some.length > 0 && el('fieldset', {}, heading('legend', title + ' · ' + some.length), some.map(item));
    return [group('It can change', may.changes), group('It can read', may.reads), may.missing && el('p', { class: 'note' }, may.missing), exact([...may.changes, ...may.reads])];
  }

  // choose is the page itself. First which program wants to get to which account (words.who), the account that is signed
  // in, with the way to use another, and what to be careful of. Then what it may do, each
  // with its box, all of them ticked, those that change something apart and before the others; where it acts, as a choice
  // where there is more than one place, an open one chosen before any other; as whom, where there is a choice; how long,
  // and how to end it. Right above the buttons "Cancel" and "Allow", whatever the place is, stands where the person goes
  // then and when to cancel. "Allow" never has the keyboard
  // when the page opens, and does nothing in the first second, so that a key that was meant for another window says no
  // yes.
  //
  // A place that is not open yet says what it lacks (words.standing) and has its own button in the place of "Allow".
  // It returns what was pressed, with the place, the scopes, the identity and the seconds that were chosen.
  function choose(asked) {
    const { service = {}, places, look = {} } = asked;
    const product = service.name || look.name || service.resource;
    const who = words.who(asked.program || {}, product);
    const to = words.whither(asked, now());
    program = who.name;
    sign = () => badgeOf(asked.program || {}, who);
    ending = 'You can end this at any time in your ' + product + ' account.';
    let place = places.find((one) => idOf(one) === picked.tenantId) || places.find((one) => one.state === words.STATE.open) || places[0];
    const does = el('div', { class: 'part' });
    const lasts = el('div', { class: 'part' });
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
          if (!scopes().length) throw new Refused('Choose at least one thing that it may do, or choose Cancel');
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
      does.replaceChildren(...(may ? things(service, place) : []).filter(Boolean));
      lasts.replaceChildren(...(may ? [
        actors.length > 1 && list('as', 'As whom', actors, actor, (one) => { picked.actsAsUserId = one.userId; }),
        list('lasts', 'For how long', lengths, length, (one) => { picked.seconds = one.seconds; }),
        el('p', { class: 'note' }, ending),
      ] : []).filter(Boolean));
      does.hidden = lasts.hidden = !may;
      const button = main.parentElement;
      main.textContent = place.state === words.STATE.open ? 'Allow' : may ? 'Show that it is you' : 'Ask an admin';
      button.hidden = !may && place.state !== words.STATE.askAdmin;
    };

    const warning = [...who.warning, ...to.warning];
    const several = places.length > 1;
    const over = words.which(places);
    const rows = places.map((one) => option(one, one === place, several && (() => {
      place = one;
      stay(true);
      draw();
    })));
    const which = el('div', { class: 'part' },
      el(several ? 'fieldset' : 'div', {}, heading(several ? 'legend' : 'h2', over.title, over.only), rows),
      !several && words.standing(place) && care(words.standing(place)));

    const pressed = ask({
      title: [el('strong', { dir: 'auto' }, who.title.slice(0, -who.wants.length)), who.wants],
      full: true,
      other: sign(),
      lead: [who.vouched && who.host && el('p', {}, el('strong', {}, who.host)), notice && care(notice), warning.length > 0 && care(...warning)],
      body: [does, which, lasts],
      last: [to.goes, to.stop].filter(Boolean).join(' '),
      others: [
        { label: 'Cancel', kind: 'second', work: () => chosen('no') },
        { label: main, kind: 'primary', work: press },
        another,
      ],
    });
    notice = '';
    draw();
    hold(main.parentElement);
    return pressed;
  }

  // askAdmin takes a sentence for the admins and sends it (AskTenantForProgram), and says that they will be mailed the
  // answer. The request itself runs out meanwhile; the program is started again then.
  async function askAdmin(asked, place) {
    const company = words.where(place);
    const note = el('input', { id: 'note', name: 'note', type: 'text', maxlength: 500, 'aria-describedby': 'about' });
    await ask({
      title: 'Ask an admin',
      lead: ['We tell the admins of ' + company + ' that you want to use this program.'],
      fields: [labeled('Why do you need it? (Optional)', note)],
      notes: ['We send them what you write here.'],
      submit: 'Send',
      work: () => call('AskTenantForProgram', { requestId: asked.requestId, tenantId: idOf(place), note: note.value.trim() }),
      others: [back],
    });
    picked.tenantId = undefined; // Nothing can be done there for now, so another place is chosen first.
    clearTimeout(runsOut); // What is said here is still true when the request has run out.
    return ask({
      title: 'We asked the admins',
      lead: ['We email you their answer.'],
      body: ['Once they allow the program, go back to it and start again there.', 'You can close this page.'],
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
      notice = err.code === 'aborted' ? 'Something changed while this page was open. Read it again.' : sentence(err.message);
      return 'changed';
    }
    return leave(address, said.yes);
  }

  // leave sends the browser to the address that the answer gave: https, http to this computer by its number or as
  // localhost, or a scheme that is a program's own. Any other is a fault. With a scheme of its own the page stays, so it
  // then says that this window can be closed, with a link to try once more.
  //
  // Without an address the program shows a code: the page says to go back to the other screen.
  function leave(address, yes) {
    const title = yes ? 'Connected' : 'Not connected';
    const other = yes ? sign() : null;
    const then = [yes ? ending : 'It got no access.', 'You can close this page.'];
    if (!address) {
      return ask({ title, other, lead: ['Go back to your other screen. The program continues there.'], body: then });
    }
    const url = new URL(address);
    const near = ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname);
    const web = url.protocol === 'https:' || (url.protocol === 'http:' && near);
    if (url.username || url.password || (!web && NOT_ITS_OWN.test(url.protocol))) {
      throw new Error('the answer goes to an address that no program can have');
    }
    if (web) show(title, el('p', { dir: 'auto' }, 'Taking you back to ' + program + '…'), el('div', { class: 'does' }, el('p', {}, then[0])), { kind: 'going', other });
    location.assign(url.href);
    if (web) return new Promise(() => {}); // The next page takes this one's place.
    return ask({
      title,
      other,
      lead: ['Go back to ' + program + '.'],
      body: [...then, el('p', {}, 'Did nothing open? ', el('a', { href: url.href }, 'Try again'), '.')],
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
      title: 'Add your name first',
      lead: ['A program can act for you only once your account has a name.'],
      fields: [labeled('Your name', name)],
      submit: 'Save',
      work: async () => {
        if (!name.value.trim()) throw new Refused('Enter your name');
        await call('UpdateProfile', { name: name.value.trim() });
        called(name.value.trim());
        return 'named';
      },
      others: [{ label: 'Cancel', kind: 'second', work: () => 'no' }, another],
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
        return step(place.steps[0].anyOf || [], { title: 'One more step', lead: [words.standing(place)], others: [{ ...back, kind: '' }] });
      case 'askAdmin':
        return askAdmin(asked, place);
      default:
        return attempt(chosen.press === 'yes' ? 'Connecting the program' : 'Telling the program', () => answer(asked, chosen), back);
    }
  }

  // open takes somebody who is signed in from the request to the answer, and reads it again after every step.
  async function open(by) {
    let changes = 0;
    for (;;) {
      const from = opened || by;
      const asked = from.type ? await from.type() : await attempt('Reading what the program asks for', () => read(from), another);
      asked.look = wear(asked.look);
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
  // takes out of the address what a sign-in elsewhere brought back. why is what the sign-in says under its title.
  async function begin(first, why) {
    const by = first();
    await dress();
    if (!by) {
      await over('No program sent you here, or the sign-in took too long');
      return;
    }
    for (;;) {
      try {
        if (!signedIn()) await signIn({ to: 'connect a program', why });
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
          title: 'Enter the code',
          lead: ['A program shows it on your other screen.'],
          fields: [labeled('Code', code)],
          body: ['If somebody sent you a code, close this page: they want to use your account.'],
          submit: 'Continue',
          work: () => {
            if (!code.value.trim()) throw new Refused('Enter the code');
            return read({ code: code.value.trim() });
          },
          others: [another],
        });
      },
    };
  }

  return Object.freeze({ begin, typed, arrive, fail });
})();
