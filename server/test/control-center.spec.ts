import {test,expect} from "@playwright/test";
import {createApp} from "../src/app.js";
import {openDatabase} from "../src/database.js";
import type {AddressInfo} from "node:net";

for(const viewport of [{width:1440,height:1000},{width:390,height:844}]) {
  test(`plain LAN HTTP: approved browser devices, signed messages and administrator cancellation (${viewport.width}px)`,async({browser})=>{
    const db=openDatabase(":memory:"),server=createApp(db,{setupToken:"test-setup",testMessenger:true}).listen(0,"127.0.0.1");
    await new Promise<void>(resolve=>server.once("listening",resolve));
    const origin=`http://intercom.test:${(server.address() as AddressInfo).port}`;
    const context=await browser.newContext({viewport}),admin=await context.newPage(),errors:string[]=[];
    context.on("page",p=>p.on("pageerror",e=>errors.push(e.message)));
    admin.on("pageerror",e=>errors.push(e.message));admin.on("dialog",d=>d.accept());
    try {
      await admin.goto(origin);
      await admin.getByLabel("Household name").fill("LAN household");
      await admin.getByLabel("Setup token").fill("test-setup");
      await admin.getByLabel("Administrator password").fill("long-household-password");
      await admin.getByRole("button",{name:"Create household",exact:true}).click();
      await expect(admin.getByRole("heading",{name:"Overview",exact:true})).toBeVisible();
      await admin.getByRole("button",{name:"Devices",exact:true}).click();
      const clients=[];
      for(const name of ["Office","Kitchen"]) {
        const client=await context.newPage();await client.goto(origin+"/test-messenger");
        expect(await client.evaluate(()=>isSecureContext)).toBe(false);
        await client.getByLabel("Test device name").fill(name);
        await expect(client.getByLabel("Gateway address")).toHaveValue(origin);
        await client.getByRole("button",{name:"Request access",exact:true}).click();
        await expect(client.getByRole("heading",{name:/Pairing code: \d{6}/})).toBeVisible();
        const code=(await client.getByRole("heading",{name:/Pairing code: \d{6}/}).innerText()).match(/\d{6}/)![0];
        await admin.getByRole("button",{name:"Refresh pending enrollments",exact:true}).click();
        await expect(admin.getByRole("button",{name:`Approve ${name}`,exact:true})).toBeDisabled();
        await admin.getByLabel(`${name} pairing code`,{exact:true}).fill(code);
        await admin.getByRole("button",{name:`Approve ${name}`,exact:true}).click();
        await expect(admin.getByRole("heading",{name,exact:true})).toBeVisible();
        await client.getByRole("button",{name:"Connect after approval",exact:true}).click();
        await expect(client.getByRole("button",{name:"Check for messages",exact:true})).toBeVisible();
        clients.push(client);
      }
      const [sender,recipient]=clients;
      await sender.getByRole("button",{name:"Check for messages",exact:true}).click();
      await sender.getByLabel("Destination", {exact:true}).selectOption({label:"Kitchen"});
      await sender.getByLabel("Message",{exact:true}).fill("Dinner from a signed HTTP client");
      await sender.getByRole("button",{name:"Send message",exact:true}).click();
      await expect(sender.getByLabel("Message",{exact:true})).toHaveValue("");
      await recipient.getByRole("button",{name:"Check for messages",exact:true}).click();
      await expect(recipient.getByText("Dinner from a signed HTTP client",{exact:true})).toBeVisible();
      await recipient.getByRole("button",{name:"Mark opened",exact:true}).click();
      await admin.getByRole("button",{name:"Refresh",exact:true}).click();
      await admin.getByRole("button",{name:"Message archive",exact:true}).click();
      await expect(admin.getByText("Opened",{exact:true})).toBeVisible();
      await sender.getByLabel("Message",{exact:true}).fill("Cancel this pending message");
      await sender.getByRole("button",{name:"Send message",exact:true}).click();
      await expect(sender.getByLabel("Message",{exact:true})).toHaveValue("");
      await admin.getByRole("button",{name:"Refresh",exact:true}).click();
      await admin.getByRole("button",{name:"Cancel pending delivery",exact:true}).click();
      await expect(admin.getByText("Canceled",{exact:true})).toBeVisible();
      await admin.getByRole("button",{name:"Messages",exact:true}).click();
      await admin.getByLabel("Display name",{exact:true}).fill("Mom & Dad");
      await admin.getByRole("button",{name:"Save display name",exact:true}).click();
      await admin.getByLabel("Message recipient").selectOption({label:"Kitchen"});
      await admin.getByLabel("Message",{exact:true}).fill("A hello from Mom & Dad");
      await admin.getByRole("button",{name:"Send message",exact:true}).click();
      await expect(admin.getByLabel("Message",{exact:true})).toHaveValue("");
      await recipient.getByRole("button",{name:"Check for messages",exact:true}).click();
      await expect(recipient.getByText("A hello from Mom & Dad",{exact:true})).toBeVisible();
      await recipient.getByLabel("Destination",{exact:true}).selectOption({label:"Mom & Dad"});
      await recipient.getByLabel("Message",{exact:true}).fill("Hello back to the gateway");
      await recipient.getByRole("button",{name:"Send message",exact:true}).click();
      await expect(recipient.getByLabel("Message",{exact:true})).toHaveValue("");
      await admin.getByRole("button",{name:"Refresh conversation / mark read",exact:true}).click();
      await expect(admin.getByText("Hello back to the gateway",{exact:true})).toBeVisible();
      await admin.getByLabel("Display name",{exact:true}).fill("Parents 💚");
      await admin.getByRole("button",{name:"Save display name",exact:true}).click();
      await expect(admin.getByText("A hello from Mom & Dad",{exact:true})).toBeVisible();
      await admin.route("**/api/admin/messaging/send",async route=>{
        const url=new URL(route.request().url());
        await route.fetch({url:route.request().url().replace("intercom.test","127.0.0.1"),
          headers:{...route.request().headers(),host:url.host}});
        await route.abort("failed");
      },{times:1});
      await admin.getByLabel("Message",{exact:true}).fill("Retry this only once");
      await admin.getByRole("button",{name:"Send message",exact:true}).click();
      await expect(admin.getByRole("button",{name:"Retry same message",exact:true})).toBeEnabled();
      await admin.reload();
      await admin.getByRole("button",{name:"Messages",exact:true}).click();
      await expect(admin.getByLabel("Message",{exact:true})).toHaveValue("Retry this only once");
      await admin.getByRole("button",{name:"Retry same message",exact:true}).click();
      await expect(admin.getByLabel("Message",{exact:true})).toHaveValue("");
      expect(db.prepare("SELECT count(*) AS n FROM messages WHERE text=?").get("Retry this only once")!.n).toBe(1);
      expect(await admin.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      expect(errors).toEqual([]);
    }finally {
      await context.close();
      await new Promise<void>(resolve=>server.close(()=>resolve()));db.close();
    }
  });
}
