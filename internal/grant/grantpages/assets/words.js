'use strict';

// What the pages about programs say, made out of what the service answered. Nothing here touches the page, calls
// anything or looks at a clock: the time is handed in. So every sentence can be held to its case.
//
// Whatever a program says of itself is quoted, and is never the beginning of a sentence of ours. The page writes it as
// text.
const words = (() => {
  const KNOWN = Object.freeze({
    address: 'PROGRAM_KNOWN_BY_ADDRESS', registration: 'PROGRAM_KNOWN_BY_REGISTRATION', app: 'PROGRAM_KNOWN_BY_APP',
  });
  const STATE = Object.freeze({
    open: 'PROGRAM_PLACE_STATE_OPEN', moreProof: 'PROGRAM_PLACE_STATE_MORE_PROOF', askAdmin: 'PROGRAM_PLACE_STATE_ASK_ADMIN',
    asked: 'PROGRAM_PLACE_STATE_ASKED', refused: 'PROGRAM_PLACE_STATE_REFUSED',
  });

  const MINUTE = 60;
  const HOUR = 60 * MINUTE;
  const DAY = 24 * HOUR;
  const UNITS = [['a day', 'days', DAY], ['an hour', 'hours', HOUR], ['a minute', 'minutes', MINUTE]];
  const USUAL = new Map([[DAY, 'A day'], [7 * DAY, 'A week'], [30 * DAY, '30 days'], [365 * DAY, 'A year']]);

  // The most letters of a name that are shown.
  const LONGEST = 100;
  // What a text ends its line with, and what turns the direction of the words after it or cannot be seen.
  const BREAKS = /[\p{Cc}\p{Zl}\p{Zp}\s]+/gu;
  const TURNS = /[\u061c\u200b\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
  // With another one in it a name could end its own quotation and go on as a sentence of ours.
  const QUOTATION = /["\u00ab\u00bb\u201c-\u201f\u2039\u203a\u275d\u275e\u300c-\u300f\u301d-\u301f\uff02]/g;

  // plain is a text of somebody else's as one line, and no longer than a name is.
  function plain(text) {
    const letters = Array.from(String(text || '').replace(TURNS, '').replace(BREAKS, ' ').trim());
    return letters.length > LONGEST ? letters.slice(0, LONGEST).join('') + '…' : letters.join('');
  }

  // quote sets a text apart: in quotation marks, and between two marks that keep the direction it is written in to it.
  function quote(text) { return '"\u2068' + plain(text).replace(QUOTATION, "'") + '\u2069"'; }

  // counted is a number of one unit in words.
  function counted(number, [one, many]) { return number === 1 ? one : number + ' ' + many; }

  function capital(text) { return text[0].toUpperCase() + text.slice(1); }

  // trusted says whether somebody here answers for a program and for its name. Nobody can answer for one that
  // registered itself, as it has another id each time.
  function trusted(program) {
    return program.knownBy === KNOWN.app || (Boolean(program.vouched) && program.knownBy !== KNOWN.registration);
  }

  // who says which program asks. shown is what stands large: the name of an app and of a program the staff vouch for, the
  // host of one that is known by its address, and "A program" for one that registered itself. quoted is what the program
  // calls itself, where nobody has checked it: 'It calls itself "…".' warning is what to think of that: that only the
  // address is proved, or that nothing is.
  function who(program) {
    const name = plain(program.name);
    if (trusted(program) && name) return { shown: name, quoted: '', warning: '' };
    const quoted = name ? 'It calls itself ' + quote(name) + '.' : 'It does not say what it is called.';
    const host = program.knownBy === KNOWN.address ? plain(program.host) : '';
    if (host) return { shown: host, quoted, warning: 'Only the address is checked. Nobody here has checked the name.' };
    return { shown: 'A program', quoted, warning: 'Nobody here has checked who made it, and any program can use any name.' };
  }

  // whither says where the answer goes, and in stop when not to give one. On this computer: that any program here can
  // give itself any name, and to go on only if the person just started this one. For a code: the network and how long ago
  // it asked, to go on only if they started it on a screen before them, and to stop if somebody sent them the code. Else
  // the host, where a program that somebody here answers for needs no warning.
  function whither(asked, nowMs) {
    if (asked.byCode) {
      const network = plain(asked.askedFrom);
      return {
        goes: 'It shows its code on another screen. It asked ' + ago(asked.askedAt, nowMs)
          + (network ? ' from the network address ' + network : '') + '.',
        stop: 'Go on only if you started it yourself, on a screen in front of you. If somebody sent you the code, stop: they want to use your account.',
      };
    }
    if (asked.thisComputer) {
      return {
        goes: 'Your answer goes to a program on this computer.',
        stop: 'Any program on this computer can use any name. Go on only if you started this one just now.',
      };
    }
    return {
      goes: 'Your answer goes to ' + plain(asked.answerHost) + '.',
      stop: trusted(asked.program || {}) ? '' : 'Go on only if you came here from there yourself. If somebody sent you a link to this page, stop.',
    };
  }

  // may says what the program asks to do in one place: what only reads, then what changes something, each by its label
  // and by its scope where it has none. missing is how many things it asks for that the place does not let it have.
  function may(service, place) {
    const asks = service.scopes || [];
    const lets = asks.filter((one) => (place.scopes || []).includes(one.scope));
    const said = (one) => ({ scope: one.scope, label: plain(one.label) || 'What the service calls ' + quote(one.scope) });
    const left = asks.length - lets.length;
    return {
      reads: lets.filter((one) => !one.changes).map(said),
      changes: lets.filter((one) => one.changes).map(said),
      missing: left === 0 ? '' : left === 1
        ? 'One more thing that it asks for is not allowed here.'
        : left + ' more things that it asks for are not allowed here.',
    };
  }

  // where is the name of a place: the company's, or "Your own space".
  function where(place) {
    if (!place.tenant) return 'Your own space';
    return plain(place.tenant.name) || plain(place.tenant.domain) || 'A company without a name';
  }

  // standing is the sentence that a place says of itself where the person cannot say yes yet: one more thing to prove,
  // an admin who has to allow it, an admin who was asked, or never. Empty for one that is open.
  function standing(place) {
    const company = place.tenant ? where(place) : '';
    switch (place.state) {
      case STATE.open:
        return '';
      case STATE.moreProof:
        if (!(place.steps || []).length) return (company || 'It') + ' asks for more than you can show on this page.';
        return company ? company + ' asks you to show once more that it is you.' : 'Here you have to show once more that it is you.';
      case STATE.askAdmin:
        return 'An admin of ' + (company || 'your company') + ' has to allow this program first.';
      case STATE.asked:
        return 'You asked the admins of ' + (company || 'your company') + '. They have not answered yet.';
      default:
        return company ? company + ' does not let this program in.' : 'This program is not let into your own space.';
    }
  }

  // shut says whether a program is let into none of the places.
  function shut(places) {
    return places.length > 0 && places.every((place) => place.state === STATE.refused);
  }

  // nameless says whether an account is a person's that has no name yet. No program acts for such an account, and a name
  // is what the person can add. An account that nobody signed up for lacks more than that.
  function nameless(user) {
    return !user.isAnonymous && !String(user.name || '').trim();
  }

  // lasting returns the choices of how long, each with its words and its seconds, 0 for until somebody ends it: a day, a
  // week, 30 days, a year, and until I end it. Those that are longer than the place lets it are left out, and the longest
  // that it lets is the last one, which is the one that is chosen at first.
  function lasting(longestSeconds) {
    const longest = Number(longestSeconds || 0);
    const choices = [...USUAL].filter(([seconds]) => longest === 0 || seconds < longest).map(([seconds, said]) => ({ words: said, seconds }));
    if (longest === 0) return [...choices, { words: 'Until I end it', seconds: 0 }];
    return [...choices, { words: USUAL.get(longest) || span(longest), seconds: longest }];
  }

  // span says a length of time in the largest unit that it is a whole number of, and never as longer than it is.
  function span(seconds) {
    const unit = UNITS.find(([, , size]) => seconds % size === 0) || UNITS[UNITS.length - 1];
    return seconds < MINUTE ? 'Less than a minute' : capital(counted(Math.floor(seconds / unit[2]), unit));
  }

  // whose says as whom a program can act, each with the id that the service knows it by: as the person, whose id is left
  // empty, or as one of the identities the person owns.
  function whose(place) {
    return [
      { words: 'As you', userId: '' },
      ...(place.actors || []).map((one) => ({ words: 'As ' + (plain(one.name) || quote(one.userId)), userId: one.userId })),
    ];
  }

  // ago says how long ago in words: "a moment ago", "3 minutes ago".
  function ago(atText, nowMs) {
    const seconds = (nowMs - Date.parse(atText || '')) / 1000;
    if (Number.isNaN(seconds)) return 'at a time that is not known';
    const unit = UNITS.find(([, , size]) => seconds >= size);
    return unit ? counted(Math.floor(seconds / unit[2]), unit) + ' ago' : 'a moment ago';
  }

  return Object.freeze({ KNOWN, STATE, who, whither, may, where, standing, shut, nameless, lasting, whose, ago });
})();
