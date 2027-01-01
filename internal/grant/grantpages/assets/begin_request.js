// The page that a program's request leads to: the id is in its own address, and is taken out of it.
asking.begin(() => {
  const requestId = asking.arrive();
  return requestId ? { requestId } : null;
}, 'We then show you which program it is, and you decide.').catch(asking.fail);
