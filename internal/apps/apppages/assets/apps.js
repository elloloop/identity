
// The page of a person's apps. Each is a link to where the app starts. What an app still asks for is said here and
// asked for there, by the app's own page.
(async () => {
  const { Lapsed, again, arrive, ask, attempt, call, dress, either, el, fail, forget, mark, named, page, person, signedIn, signIn, webAddress } = prove;

  // asksFor says what an app still wants to see: any one way of each step, one step after the other.
  function asksFor(mine) {
    const steps = (mine.steps || []).map((one) => either((one.anyOf || []).map(named)));
    if (steps.length) return 'Asks for ' + steps.join(', then ');
    return mine.door === 'TENANT_SELECTION_REFUSAL_MORE_PROOF_NEEDED' ? 'Asks for more than you can show yet' : '';
  }

  function tile(mine) {
    const address = webAddress(mine.launchUrl);
    if (!address) return null;
    const wants = asksFor(mine);
    return el('li', {}, el('a', { class: 'tile', href: address.href, rel: 'noreferrer' },
      mark(mine.logoUrl) || el('span', { class: 'mark letter', 'aria-hidden': 'true' }, [...mine.name][0].toUpperCase()),
      el('strong', {}, mine.name),
      mine.appRole ? el('small', {}, 'You are ' + mine.appRole) : null,
      wants ? el('small', {}, wants) : null));
  }

  // groups puts the apps of one owner together, in the order the service gave them.
  function groups(apps) {
    const owners = new Map();
    for (const mine of apps) {
      const owner = mine.tenantId || '';
      if (!owners.has(owner)) owners.set(owner, { name: mine.tenantName || '', apps: [] });
      owners.get(owner).apps.push(mine);
    }
    return [...owners.values()].map((owner) => el('section', {},
      owner.name ? el('h2', {}, owner.name) : null,
      el('ul', { class: 'tiles' }, owner.apps.map(tile))));
  }

  // list shows the apps until the person wants to be somebody else.
  async function list() {
    const answer = await attempt('Your apps', () => call('ListMyApps', {}));
    if (typeof answer !== 'object') throw new Lapsed('');
    const { apps = [] } = answer;
    page.classList.toggle('wide', apps.length > 0);
    await ask({
      title: 'Your apps',
      lead: apps.length ? groups(apps) : ['There is no app for this account yet.'],
      others: [{
        label: person() ? 'You are signed in as ' + person() + '. Use another account' : 'Use another account', kind: 'link',
        work: () => {
          throw new Lapsed('');
        },
      }],
    });
  }

  async function main() {
    arrive();
    await dress();
    for (;;) {
      try {
        if (!signedIn()) await signIn();
        await list();
      } catch (err) {
        if (!(err instanceof Lapsed)) throw err;
        page.classList.remove('wide');
        forget();
        again(err.message);
      }
    }
  }

  main().catch(fail);
})();
