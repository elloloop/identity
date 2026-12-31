
// The page an app's request leads to. It has the person prove who they are, asks the service whether the app is open
// to them, and sends them on to it, or says why not. It names the app only once the service has.
(async () => {
  const {
    Lapsed, MORE_PROOF, Refused, again, arrive, ask, attempt, call, dress, el, fail, forget, glyph, go, now, sentence, signedIn, signIn,
    step, wear, whomToAsk,
  } = prove;

  // What an app may read, by the words of its request.
  const READS = Object.freeze({
    openid: 'Who you are, by the id of your account',
    profile: 'Your name, your username and your picture',
    email: 'Your email address, and whether it is checked',
    groups: 'The names of the groups you are in',
    roles: 'What you are here, and in each company you belong to',
  });
  // How often in a row the service may say that the request changed before the page says so.
  const MOST_CHANGES = 3;

  // Over says that the app's request can no longer be answered.
  class Over extends Error {}

  const requestId = arrive();
  let app = null;    // The app and its owner, once the service named them.
  let runsOut = 0;   // The timer that fires when the request does.

  const another = {
    kind: 'account',
    work: () => {
      throw new Lapsed('');
    },
  };

  // read asks the service what the app wants, and how things stand between it and the person.
  async function read() {
    try {
      return await call('GetOIDCAuthorization', { requestId });
    } catch (err) {
      if (!(err instanceof Refused)) throw err;
      if (err.code === 'failed_precondition' && err.details.includes(MORE_PROOF)) throw new Lapsed('Sign in again to open this app.');
      if (['failed_precondition', 'not_found', 'invalid_argument'].includes(err.code)) throw new Over(err.message);
      throw err;
    }
  }

  // over is the page of a request that ran out. Where the service has named the app and it has a place to start, that
  // is where to go.
  async function over(why) {
    clearTimeout(runsOut);
    let start = '';
    if (app !== null && signedIn()) {
      try {
        const { apps = [] } = await call('ListMyApps', {});
        start = (apps.find((mine) => mine.clientId === app.clientId) || {}).launchUrl || '';
      } catch {
        start = ''; // The sentence below is as true without the button.
      }
    }
    await ask({
      title: 'This request is over',
      lead: [why ? sentence(why) : 'It was open for too long. Nothing was shared with the app.'],
      body: [start ? 'Open the app again to start over.' : 'Go back to the app and start again there.'],
      others: start ? [{ label: 'Open ' + app.clientName + ' again', kind: 'primary', work: () => go(start) }] : [],
    });
  }

  // watch ends the page when the request runs out while it is open.
  function watch(untilMs) {
    clearTimeout(runsOut);
    const left = Number(untilMs) - now();
    if (left > 0) runsOut = setTimeout(() => over('').catch(fail), left);
  }

  // no is a page that the person cannot get past here, except as somebody else.
  function no(title, [line, ...body], others = []) {
    return ask({ title, lead: [line], body, others: [...others, another] });
  }

  // shut says why the door of the app's owner stays closed, whatever the person proves. It returns nothing where it
  // does not.
  function shut(asked) {
    const company = asked.look?.tenant?.name || 'the company';
    const retry = [{ label: 'Try again', kind: 'primary', work: () => true }];
    const helper = whomToAsk(asked.look || {});
    switch (asked.door || '') {
      case '':
      case 'TENANT_SELECTION_REFUSAL_UNSPECIFIED':
      case 'TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED':
        return null;
      case 'TENANT_SELECTION_REFUSAL_NOT_A_MEMBER':
        return no('You have no access to this app', ['It is not open to this account.', 'If you think it should be, ask whoever sent you here, or use another account.']);
      case 'TENANT_SELECTION_REFUSAL_ADDRESS_GONE':
        return no('Your place at ' + company + ' is paused', ['The address you belong there by is no longer yours.', helper]);
      case 'TENANT_SELECTION_REFUSAL_ENDED':
        return no('Your time at ' + company + ' has ended', ['Somebody there can renew it.', helper]);
      case 'TENANT_SELECTION_REFUSAL_NETWORK':
        return no('This app opens only from some networks', [company + ' lets people in from its own networks alone. Join one, then try again.', helper], retry);
      default:
        return no('This app cannot be opened just now', [sentence(company + ' could not be reached'), helper], retry);
    }
  }

  // allow asks the person to let the app read what it asked for. It returns whether they did.
  function allow(asked) {
    const reads = (asked.scopes || []).map((scope) => READS[scope] || 'What it calls "' + scope + '"');
    return ask({
      title: 'Allow ' + asked.clientName + '?',
      ready: false,
      lead: ['Nothing is shared until you choose Allow.'],
      body: [
        el('h2', { class: 'group' }, 'It asks to read'),
        el('ul', {}, reads.map((what) => el('li', { class: 'line' }, glyph('check'), el('span', {}, what)))),
      ],
      others: [
        { label: 'Deny', kind: 'second', work: () => decide(asked, false) },
        { label: 'Allow', kind: 'primary', work: () => decide(asked, true) },
        another,
      ],
    });
  }

  // decide answers the request and leaves for the app. It returns where the request has to be read again.
  async function decide(asked, approve) {
    try {
      const { redirectUri } = await call('DecideOIDCAuthorization', { requestId, expectedRevision: asked.revision, approve });
      clearTimeout(runsOut);
      return await go(redirectUri);
    } catch (err) {
      if (!(err instanceof Refused)) throw err;
      if (['aborted', 'permission_denied'].includes(err.code)) return 'changed';
      if (err.code === 'not_found') throw new Over(err.message);
      throw err;
    }
  }

  // judge does the one thing that stands next between the person and the app, and says what came of it.
  async function judge(asked) {
    const door = shut(asked);
    if (door !== null) return door;
    const { clientName: name, steps = [], look = {} } = asked;
    if (!asked.fits) return no('You have no access to ' + name, ['It is open to other people here.', whomToAsk(look)]);
    if (steps.length) {
      const who = look.tenant?.name || name;
      return step(steps[0].anyOf || [], {
        title: 'One more step',
        lead: [who + ' asks you to show this before ' + name + ' opens.'],
        others: [another],
      });
    }
    if (!asked.mayOpen) {
      return no(name + ' asks for more than you can show', ['Nothing you can prove on this page opens it.', whomToAsk(look)]);
    }
    if (asked.consentRequired) return allow(asked);
    return attempt('Opening ' + name, () => decide(asked, true), another);
  }

  // open takes a person who is signed in to the app.
  async function open() {
    let changes = 0;
    for (;;) {
      const asked = await attempt('Opening the app', read, another);
      if (typeof asked !== 'object') continue;
      asked.look = wear(asked.look);
      if (asked.clientName) app = { clientId: asked.clientId, clientName: asked.clientName };
      watch(asked.requestExpiresAtMs);
      changes = await judge(asked) === 'changed' ? changes + 1 : 0;
      if (changes >= MOST_CHANGES) throw new Over('This app is being changed just now');
    }
  }

  // main starts over whenever the session is not enough, or the person wants another.
  async function main() {
    await dress();
    if (!requestId) {
      await over('No app sent you here, or the sign-in took too long');
      return;
    }
    for (;;) {
      try {
        if (!signedIn()) await signIn({ to: 'open your app' });
        await open();
      } catch (err) {
        if (err instanceof Over) {
          await over(err.message);
          return;
        }
        if (!(err instanceof Lapsed)) throw err;
        clearTimeout(runsOut);
        app = null;
        forget();
        again(err.message);
      }
    }
  }

  main().catch(fail);
})();
