# AuthMeRemastered API

The `authme-api` jar (`AuthMeRemastered-API-<version>-<sha>.jar`, attached to every release) contains only the
Bukkit events of AuthMe, compiled for Java 8, with `spigot-api` as a `provided` dependency. No implementation
classes are shipped. Add it as a compile-only dependency of your plugin and declare `softdepend: [AuthMe]`.

```xml
<dependency>
  <groupId>fr.xephi</groupId>
  <artifactId>authme-api</artifactId>
  <version>VERSION</version>
  <scope>provided</scope>
</dependency>
```

## Events (package `fr.xephi.authme.events`)

| Event | When | Cancellable |
|-------|------|-------------|
| `PlayerPreAuthEvent` | Early on join, synchronously on the player's thread, once AuthMe knows if the player is registered | yes (skips authentication) |
| `PreJoinDialogEvent` | Once per pre-join login/register dialog, just before it is shown | yes (skips that dialog only) |
| `PreJoinVerifiedEvent` | Native credentials and required factors verified for one configuration connection, before admission tasks | via `reject(reason)` |
| `AuthMeAsyncPreLoginEvent` | Player runs `/login` (before the password check) | via `setCanLogin(false)` |
| `AuthMeAsyncPreRegisterEvent` | Player runs `/register` | via `setCanRegister(false)` |
| `LoginEvent` | Player authenticated | no |
| `LogoutEvent` | Player logs out | no |
| `FailedLoginEvent` | Wrong password | no |
| `RegisterEvent` | Player registered | no |
| `UnregisterByPlayerEvent` / `UnregisterByAdminEvent` | Account removed | no |
| `EmailChangedEvent` | E-mail added/changed | yes |
| `RestoreSessionEvent` | Session about to be resumed | yes |
| `ProtectInventoryEvent` / `RestoreInventoryEvent` | Inventory hidden/restored | yes |
| `AuthMeTeleportEvent`, `FirstSpawnTeleportEvent`, `SpawnTeleportEvent` | AuthMe teleports a player | yes |

`PasswordEncryptionEvent` (custom hash algorithm) references the encryption SPI and stays in the plugin jar.
All events extend `CustomEvent`, which inherits `Event#isAsynchronous()` so handlers can tell which
thread they are on.

## PlayerPreAuthEvent: skip the join-event-plus-scheduler-wait pattern

Fired before session lookups, premium bypass, limbo creation and any login/register prompt or dialog.
Fields: `getPlayer()`, `isRegistered()`, `getSource()` (`JOIN` or `PROXY`).

* `forceLogin()` logs a **registered** player in without a password; the prompt is never shown and the normal
  `LoginEvent` follows. It is ignored for unregistered players. As with AuthMe's own force login, a TOTP code
  is **not** required: an integration that needs second-factor verification must not use this method. The login
  is applied once listeners return; if the player has left or is already logged in by then, it is skipped.
* `skipAuthentication()` / `setCancelled(true)` makes AuthMe ignore the player completely (no limbo, no prompt).
  The player is not marked as logged in.

```java
public final class PremiumHook implements Listener {

    private final PremiumChecker checker; // your own logic

    @EventHandler
    public void onPreAuth(PlayerPreAuthEvent event) {
        if (event.isRegistered() && checker.isVerifiedPremium(event.getPlayer())) {
            event.forceLogin();            // instead of PlayerJoinEvent + runTaskLater(...)
        }
    }

    @EventHandler
    public void skipBots(PlayerPreAuthEvent event) {
        if (event.getPlayer().hasPermission("myplugin.trusted")) {
            event.skipAuthentication();    // handled elsewhere
        }
    }
}
```

The event is always dispatched synchronously on the player's owning thread (the main thread on Bukkit/Paper,
the player's region thread on Folia), so `isAsynchronous()` is always `false` and handlers may safely interact
with the player. AuthMe waits for all listeners before continuing the asynchronous join, so keep handlers fast
and non-blocking. If a handler throws, Bukkit logs it and AuthMe continues with the regular prompt.

## PreJoinDialogEvent: intercept pre-join login/register dialogs

Fired once for each dialog AuthMe shows during Paper/Folia's `AsyncPlayerConnectionConfigureEvent` phase,
immediately before the dialog is sent. No `Player` exists yet: fields are `getPlayerName()`, `getPlayerId()`
(and `getUuid()`), `getAddress()`/`getInetAddress()` (nullable), `getDialogType()` (`LOGIN` or `REGISTER`)
and `isRegistered()`. The event is asynchronous (`isAsynchronous()` is `true`), so use only thread-safe
Bukkit API in a handler and return quickly — the configuration thread waits for the dialog response.

`setCancelled(true)` suppresses that dialog; the player joins normally and AuthMe's regular post-join
login/register prompt runs instead. Cancelling never authenticates the player. A listener that throws
is logged and cannot prevent the join or the dialog.

## PreJoinVerifiedEvent: hold configuration after native verification

The TerZer distribution adds `PreJoinVerifiedEvent` for integrations such as required resource packs.
It is asynchronous and fires only when AuthMe has verified the native credentials and required factors,
or accepted an authorized force-login, for the exact connection. `getAuthenticationMethod()` reports `PASSWORD`, `PASSWORD_TOTP`, `REGISTRATION`,
`PREMIUM`, `PREMIUM_ENROLLMENT`, or `FORCE_LOGIN`. The latter represents an authorized administrative/proxy
force-login of an existing account on the exact current waiting session, rather than a credential check.
It still waits for every admission task and revalidates the account and session before continuing.
Cancellation, recovery fallback, an incomplete second factor without authorized force-login, and an
unverified premium name never produce a verified event.

The event exposes `getPlayerName()`, `getPlayerId()`, `getAddress()`, `getSessionId()` and the supported
platform connection through `getConnection(Class<T>)`. For Paper/Folia, pass
`PlayerConfigurationConnection.class`. This accessor performs a checked cast rather than reflecting into
private state. A session id belongs to the current AuthMe runtime; always retain the actual connection
identity with it. No credential, password hash, TOTP secret or retained premium proof is exposed.

Register work lazily with `addTask(Supplier<? extends CompletionStage<?>>)`. AuthMe waits until every event
listener returns, seals registration, and checks for rejection before invoking any supplier. A later listener
can therefore reject the connection before an earlier listener's pack UI/download starts. Every returned
stage must complete normally. Each supplier must return its stage promptly without blocking: the admission
deadline bounds asynchronous stage waiting, not a supplier that blocks before returning. A thrown exception,
null stage, failed stage, timeout, lost name claim or stale session disconnects the connection.
`reject(String)` accepts a plain-text disconnect reason; the first
rejection wins. Neither tasks nor rejection may be registered after the event is sealed.

```java
@EventHandler
public void onVerified(PreJoinVerifiedEvent event) {
    PlayerConfigurationConnection connection = event.getConnection(PlayerConfigurationConnection.class);
    event.addTask(() -> requiredPacks.awaitReadyAndLoaded(connection));
}
```

Use the compile-only API jar and declare `depend: [AuthMe]` when this contract is mandatory. Do not shade
the API or fall back to private AuthMe state. `settings.registration.dialog.preJoin.admissionTimeoutSeconds`
defaults to **300**, constrained to a positive maximum of **1800** seconds by the Paper/Folia adapter.
It bounds admission work after credentials were verified, independently from login/registration timeouts.

`isAdmissionApproved()` stays false during dispatch and task waiting. AuthMe sets it through its reserved
`approveAdmission()` only after every task succeeds and the current native account/session proof is checked
again. A consumer that guards the final Paper handoff must require this final receipt as well as its own
resource-pack success. Completing one task alone does not approve the whole admission.

The contract records native credential verification or authorized force-login, **not all later Player-based policies**. No Bukkit
`Player` exists during this event. Legacy `PlayerPreAuthEvent`, `AuthMeAsyncPreLoginEvent`,
`AuthMeAsyncPreRegisterEvent` and registration persistence retain their normal postjoin behavior and vetoes.
`REGISTRATION` means the supplied registration details passed native prejoin validation; it does not mean an
account has already been persisted. Email registration/recovery paths that require postjoin verification
cannot claim a completed prejoin authentication result.

AuthMe retains the proof on the exact native session and consumes it once using the connection's client
address including its ephemeral port. A later connection using the same offline name/UUID cannot inherit it.
Password verification drops the staged plaintext and retains an internal account/hash/factor fingerprint;
rotation of credentials or TOTP invalidates it. A completed TOTP factor is not requested or replayed twice.
Premium verification retains the cryptographically verified identity for that session, so a slow task does
not depend on the short-lived socket-bound handshake cache. Pending premium enrollment is finalized through
native join processing; a different current candidate or account fingerprint is rejected.

## Login prompt timing

`settings.registration.loginMessageDelay` (seconds, default `0`) controls how long AuthMe waits before the first
login reminder. Older versions waited a fixed 2 seconds; see `registerMessageDelay` for registration.
