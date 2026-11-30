import { test, expect } from '@playwright/test';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
let origin;
test.beforeAll(() => {
 origin = process.env.IDENTITY_BROWSER_FIXTURE_ORIGIN;
 if (!origin) throw new Error('global setup did not provide the owned browser fixture');
});
test.beforeEach(async({page})=>{
 await page.route('https://challenges.cloudflare.com/turnstile/v0/api.js?*',route=>route.fulfill({contentType:'application/javascript',body:`let proofCallback;window.turnstile={render(element,options){proofCallback=options.callback;element.dataset.ready='true';queueMicrotask(()=>proofCallback('offline-browser-captcha-proof'));return 1;},reset(){queueMicrotask(()=>proofCallback('offline-browser-captcha-proof'));}};`}));
});
async function start(page){const response=await fetch(origin+'/fixture/request');expect(response.ok).toBeTruthy();const info=await response.json();await page.goto(info.url);return info;}
async function signIn(page){await expect(page.locator('#captcha')).toHaveAttribute('data-ready','true');await page.getByLabel('Email',{exact:true}).fill('browser-owner@example.com');await page.getByLabel('Password',{exact:true}).fill('Offline-Browser-Password123!');await page.getByRole('button',{name:'Sign in to review'}).click();await expect(page.getByRole('heading',{name:'Authorize access to files'})).toBeVisible();}
test('real password sign-in → explicit selected non-human identity consent → native PKCE exchange → resource introspection',async({page})=>{
 const info=await start(page);await signIn(page);
 await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeDisabled();
 await expect(page.getByText('files:read',{exact:true})).toBeVisible();
 await page.getByRole('radio',{name:'Example product engineer'}).check();
 let callback;
 await page.route('http://127.0.0.1:31821/callback?*',route=>{callback=new URL(route.request().url());return route.fulfill({status:200,body:'Returned to native app'});});
 await page.getByRole('button',{name:'Allow selected non-human identity'}).click();await expect(page.getByText('Returned to native app')).toBeVisible();
 expect(callback.searchParams.get('state')).toBe('browser-csrf-state');expect(callback.searchParams.get('iss')).toBe('https://auth.example.test');
 const tokens=await fetch(origin+'/oauth/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:'desktop-client',redirect_uri:'http://127.0.0.1:31821/callback',resource:'https://files.example.test',code:callback.searchParams.get('code'),code_verifier:info.verifier})});expect(tokens.ok).toBeTruthy();const issued=await tokens.json();expect(issued.id_token).toBeUndefined();
 const admission=await fetch(origin+'/oauth/introspect',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Authorization:'Basic '+Buffer.from('files-resource:offline-resource-test-secret').toString('base64')},body:new URLSearchParams({token:issued.access_token})});expect(admission.ok).toBeTruthy();const principal=await admission.json();expect(principal.active).toBe(true);expect(principal.sub).toBe(info.non_human_identity);expect(principal.kind).toBe('non_human');expect(principal.act.sub).not.toBe(info.non_human_identity);
 const storage=await page.evaluate(()=>({local:localStorage.length,session:sessionStorage.length}));expect(storage).toEqual({local:0,session:0});
});
test('deny requires no non-human identity selection and never grants a code',async({page})=>{
 await start(page);await signIn(page);let callback;
 await page.route('http://127.0.0.1:31821/callback?*',route=>{callback=new URL(route.request().url());return route.fulfill({status:200,body:'Denied'});});
 await page.getByRole('button',{name:'Don’t allow'}).click();await expect(page.getByText('Denied',{exact:true})).toBeVisible();expect(callback.searchParams.get('error')).toBe('access_denied');expect(callback.searchParams.has('code')).toBe(false);
});
for(const mode of [{name:'desktop-light',width:1180,height:1000,colorScheme:'light'},{name:'phone-dark',width:390,height:844,colorScheme:'dark'}]){
 test('responsive '+mode.name,async({page})=>{await page.setViewportSize({width:mode.width,height:mode.height});await page.emulateMedia({colorScheme:mode.colorScheme});await start(page);await signIn(page);await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeDisabled();expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);await page.screenshot({path:join(tmpdir(),'identity-non-human-identity-consent-'+mode.name+'.png'),fullPage:true});const colors=await page.evaluate(()=>({bg:getComputedStyle(document.body).backgroundColor,fg:getComputedStyle(document.body).color}));expect(colors.bg).not.toBe(colors.fg);});
}
test('missing request fails closed and no RPC is issued',async({page})=>{let calls=0;page.on('request',r=>{if(r.url().includes('/identity.v1.'))calls++;});await page.goto(origin+'/auth/non-human-identity-consent');await expect(page.getByRole('alert')).toContainText('incomplete');await expect(page.getByRole('button',{name:'Sign in to review'})).toBeHidden();expect(calls).toBe(0);});

test('normal TOTP recovery sign-in is required before reviewing consent',async({page})=>{
 await start(page); await expect(page.locator('#captcha')).toHaveAttribute('data-ready','true');
 await page.getByLabel('Email',{exact:true}).fill('browser-totp@example.com');
 await page.getByLabel('Password',{exact:true}).fill('Offline-Browser-Password123!');
 await page.getByRole('button',{name:'Sign in to review'}).click();
 await expect(page.getByLabel('Authenticator or recovery code')).toBeVisible();
 await expect(page.getByRole('heading',{name:'Authorize access to files'})).toBeHidden();
 const result=await fetch(origin+'/fixture/recovery');const proof=await result.json();
 await page.getByLabel('Authenticator or recovery code').fill(proof.code);
 await page.getByRole('button',{name:'Verify and review'}).click();
 await expect(page.getByRole('heading',{name:'Authorize access to files'})).toBeVisible();
 await expect(page.getByText('You have no eligible active non-human identities',{exact:false})).toBeVisible();
 await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeDisabled();
});

test('expired human session returns to same-origin sign-in and never silently approves',async({page})=>{
 await start(page);let once=true;
 await page.route('**/identity.v1.IdentityService/GetNonHumanIdentityAuthorization',async route=>{if(once){once=false;await route.fulfill({status:401,contentType:'application/json',body:JSON.stringify({code:'unauthenticated',message:'session ended'})});}else await route.continue();});
 await expect(page.locator('#captcha')).toHaveAttribute('data-ready','true');
 await page.getByLabel('Email',{exact:true}).fill('browser-owner@example.com');await page.getByLabel('Password',{exact:true}).fill('Offline-Browser-Password123!');
 await page.getByRole('button',{name:'Sign in to review'}).click();await expect(page.getByRole('alert')).toContainText('sign in again');
 await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeHidden();
 await signIn(page);await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeDisabled();
});
test('untrusted display strings stay text and exact scopes remain visible',async({page})=>{
 const payload='<img src=x onerror=alert(1)>';
 await start(page);
 await page.route('**/identity.v1.IdentityService/GetNonHumanIdentityAuthorization',async route=>{const response=await route.fetch();const data=await response.json();data.clientName=payload;data.nonHumanIdentities[0].name=payload;await route.fulfill({response,json:data});});
 await signIn(page);await expect(page.getByText(payload,{exact:true})).toHaveCount(2);expect(await page.locator('img').count()).toBe(0);await expect(page.getByText('files:read',{exact:true})).toBeVisible();
});

test('review supports keyboard selection without automatic approval',async({page})=>{
 await start(page);await signIn(page);
 await page.keyboard.press('Tab');await expect(page.getByRole('radio',{name:'Example product engineer'})).toBeFocused();
 await page.keyboard.press('Space');await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeEnabled();
 await page.keyboard.press('Tab');await expect(page.getByRole('button',{name:'Don’t allow'})).toBeFocused();
 await page.keyboard.press('Tab');await expect(page.getByRole('button',{name:'Allow selected non-human identity'})).toBeFocused();
 const before=await page.evaluate(()=>getComputedStyle(document.body).backgroundColor);
 await page.emulateMedia({colorScheme:'dark'});const after=await page.evaluate(()=>getComputedStyle(document.body).backgroundColor);
 expect(after).not.toBe(before);
});
