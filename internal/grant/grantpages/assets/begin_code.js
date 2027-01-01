// The page where a code is typed. Nothing in its address is read but what a sign-in elsewhere brings back.
asking.begin(() => {
  asking.arrive();
  return asking.typed();
}, 'Then enter the code that it shows you.').catch(asking.fail);
