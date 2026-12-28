// The page where a code is typed. Nothing in its address is read but what a sign-in elsewhere brings back.
asking.begin(() => {
  asking.arrive();
  return asking.typed();
}).catch(asking.fail);
