{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.nixUpdateRemote;
  bundledUpdater = import ../package.nix { inherit pkgs; };
  updaterExe = lib.getExe cfg.package;
  staticKeysEnv = lib.concatStringsSep "," cfg.trustedPublicKeys;
  artifactArgs = [ cfg.artifact.stateRoot cfg.artifact.publicKeyFile cfg.artifact.verifier "${pkgs.coreutils}/bin/sha512sum" ]
    ++ lib.optionals cfg.artifact.bootstrap.enable [ "${pkgs.util-linux}/bin/unshare" "${pkgs.util-linux}/bin/mount" "${pkgs.util-linux}/bin/umount" ];
  runtimeKeysEnv = lib.optionalString (cfg.trustedPublicKeysFile != null) (
    "NIX_UPDATE_REMOTE_RUNTIME_KEYS=${cfg.trustedPublicKeysFile}"
  );
  formatListener = l:
    let
      addr =
        if lib.hasInfix ":" l.addr && !(lib.hasPrefix "[" l.addr)
        then "[${l.addr}]"
        else l.addr;
    in "${addr}:${toString l.port}${lib.optionalString l.allowWildcard ":wildcard"}";
in
{
  options.services.nixUpdateRemote = {
    enable = lib.mkEnableOption "restricted, signed remote system updates";
    package = lib.mkOption {
      type = lib.types.package;
      default = bundledUpdater;
      defaultText = lib.literalExpression "the bundled safe Rust updater";
    };
    user = lib.mkOption {
      type = lib.types.str;
      default = "update";
    };
    uid = lib.mkOption {
      type = lib.types.int;
      default = 2990;
    };
    hostId = lib.mkOption {
      type = lib.types.str;
      default = config.networking.hostName;
      description = "Host identifier bound into SignedClosureEnvelope anti-rollback verification.";
    };
    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/persistent/nix-update-remote";
      description = "Persistent root-owned state directory for tx.json and rollback-floor.json.";
    };
    statusFile = lib.mkOption {
      type = lib.types.str;
      default = "/run/nix-update-remote/status.json";
      readOnly = true;
      description = "Public tmpfs JSON status file reporting active transaction phase.";
    };
    requireSignedEnvelope = lib.mkOption {
      type = lib.types.bool;
      default = !cfg.artifact.enable;
      defaultText = lib.literalExpression "!config.services.nixUpdateRemote.artifact.enable";
      description = "Require a short-lived host-bound SignedClosureEnvelope with monotonic epoch on every SWITCH (default on for closure hosts).";
    };
    maxEnvelopeAgeSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 7200;
      description = "Maximum permitted lifetime (seconds) for a SignedClosureEnvelope.";
    };
    disableLocalBuilds = lib.mkOption {
      type = lib.types.bool;
      default = !cfg.artifact.enable;
      description = "Set nix.settings.max-jobs = 0 on non-builder closure hosts to prevent local builds.";
    };
    authorizedKeysFile = lib.mkOption {
      type = lib.types.str;
      default = "/persistent/ssh/authorized_keys.d/update";
      description = "Root-owned mode-0400 SSH public keys for the update account.";
    };
    trustedPublicKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Nix public keys allowed to sign complete deployable closures.";
    };
    trustedPublicKeysFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional root-owned, update-group-readable mode-0440 file with
        additional activation verification keys. A key used to import a new
        closure must first be installed in Nix's trusted-public-keys by a
        generation signed with an existing trusted key.
      '';
    };
    artifact = {
      enable = lib.mkEnableOption "the signed EROFS artifact backend instead of signed Nix closures";
      stateRoot = lib.mkOption { type = lib.types.str; default = "/persistent/system-generations"; };
      publicKeyFile = lib.mkOption { type = lib.types.str; default = "/etc/system-update/trusted.pub"; };
      bootstrap.enable = lib.mkEnableOption "required authenticated bootstrap kernel/initrd metadata in each signed image";
      verifier = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Immutable signature verifier executable supplied by the artifact integration.";
      };
    };
    health = {
      units = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "lifecycle-health-app.service" ];
        description = ''
          Units that must start successfully after a switch. Units that already
          failed before the update do not block it.
        '';
      };
      ignoredUnits = lib.mkOption {
        type = lib.types.listOf (lib.types.strMatching "[A-Za-z0-9:_.@\\\\-]+\\.[a-z]+");
        default = [ ];
        example = [ "backup-freshness.service" ];
        description = ''
          Units whose failure never counts against an update, before, during
          or after the switch: checks of outcomes outside this system, such
          as a late backup or an unreachable peer, which a rollback cannot
          repair. They report their failures through their own channel.
        '';
      };
      settleSeconds = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 10;
        description = "How long after a switch units may still fail before the new system counts as healthy.";
      };
      timeoutSeconds = lib.mkOption {
        type = lib.types.ints.positive;
        default = 600;
        description = "How long health units and repair restarts may take.";
      };
      sshPorts = lib.mkOption {
        type = lib.types.listOf lib.types.port;
        default = lib.optionals config.services.openssh.enable config.services.openssh.ports;
        defaultText = lib.literalExpression "config.services.openssh.ports when OpenSSH is enabled";
        description = "Ports on which sshd must listen after a switch and after a rollback.";
      };
      sshListeners = lib.mkOption {
        type = lib.types.listOf (lib.types.submodule {
          options = {
            addr = lib.mkOption { type = lib.types.str; };
            port = lib.mkOption { type = lib.types.port; };
            allowWildcard = lib.mkOption { type = lib.types.bool; default = false; };
          };
        });
        default = lib.optionals config.services.openssh.enable (
          if (config.services.openssh.listenAddresses or [ ]) != [ ] then
            lib.concatMap (l:
              if (l.port or null) != null then
                [ { addr = l.addr; port = l.port; allowWildcard = false; } ]
              else
                map (port: { addr = l.addr; inherit port; allowWildcard = false; }) config.services.openssh.ports
            ) config.services.openssh.listenAddresses
          else
            lib.concatMap (port: [
              { addr = "0.0.0.0"; inherit port; allowWildcard = false; }
            ]) config.services.openssh.ports
        );
        defaultText = lib.literalExpression "derived from services.openssh.listenAddresses or explicit ports";
        description = "Explicit (addr, port) SSH listeners verified after switch and rollback (prevents other SSH daemons from masking a missing listener).";
      };
    };
    commitUnits = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[A-Za-z0-9:_.@\\\\-]+\\.[a-z]+");
      default = [ ];
      example = [ "nmbl-rescue-verify.service" ];
      description = ''
        Units the broker starts, without waiting for them, after each
        committed closure update: checks of what the commit installed. Their
        result never changes the update's outcome; a failing one reports
        through its own unit state. A commit whose units did not start, for
        instance because the host rebooted first, starts them when the broker
        next starts, typically at the next boot.
      '';
    };
    commitUnitsPendingFile = lib.mkOption {
      type = lib.types.strMatching "/.*";
      default = "/nix/var/nix-update-remote/commit-units-pending";
      description = ''
        Root-only record of a committed system whose `commitUnits` have not
        started yet. It must survive a reboot whenever the system profile
        does; the default sits next to that profile in `/nix/var`, which
        impermanence hosts keep. `/var/lib/nix-update-remote` would not do
        on such hosts.
      '';
    };
    probe = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Probe the update path continuously: a timer runs the update
          account's login program as that account, which asks the broker
          for its version through the control socket and the same peer
          check as an update. `nix-update-remote-probe.service` fails when
          the broker is down, refuses the login program or runs another
          updater than the current system's.
        '';
      };
      interval = lib.mkOption {
        type = lib.types.str;
        default = "5min";
        description = "Time between two probes (systemd time span).";
      };
    };
    reportQueue = lib.mkOption {
      type = lib.types.str;
      default = "/persistent/system-update-reports";
      description = "Durable root-owned events awaiting asynchronous notification; reporting never blocks recovery updates.";
    };
    hookUser = lib.mkOption { type = lib.types.str; default = "update-notifier"; };
    hookUid = lib.mkOption { type = lib.types.int; default = 2993; };
    hookGid = lib.mkOption { type = lib.types.int; default = cfg.hookUid; };
    hookPath = lib.mkOption { type = lib.types.str; default = "/run/current-system/sw/bin"; };
    beforeHooks = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Notification executables for durable before events, delivered asynchronously as hookUser; outages never abort updates.";
    };
    afterHooks = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Notification executables for durable activation outcomes, retried asynchronously as hookUser.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.artifact.enable || (lib.hasPrefix "/" cfg.artifact.stateRoot && !(lib.hasPrefix "/nix/store" cfg.artifact.stateRoot)
          && lib.hasPrefix "/" cfg.artifact.publicKeyFile && lib.hasPrefix "/nix/store/" cfg.artifact.verifier);
        message = "Artifact updates need a mutable absolute state root, absolute public key, and immutable verifier.";
      }
      {
        assertion =
          lib.hasPrefix "/" cfg.authorizedKeysFile
          && !(lib.hasPrefix "/nix/store/" cfg.authorizedKeysFile)
          && baseNameOf cfg.authorizedKeysFile == cfg.user;
        message = "remoteUpdate.authorizedKeysFile must be an absolute mutable file named after the user.";
      }
      {
        assertion = cfg.artifact.enable || cfg.trustedPublicKeys != [ ] || cfg.trustedPublicKeysFile != null;
        message = "remoteUpdate requires a static or runtime deployment signing public key.";
      }
      {
        assertion =
          cfg.trustedPublicKeysFile == null
          || (lib.hasPrefix "/" cfg.trustedPublicKeysFile
            && !(lib.hasPrefix "/nix/store/" cfg.trustedPublicKeysFile));
        message = "remoteUpdate.trustedPublicKeysFile must be an absolute mutable path.";
      }
      {
        assertion = lib.all (lib.hasPrefix "/nix/store/") (cfg.beforeHooks ++ cfg.afterHooks);
        message = "remoteUpdate hooks must be absolute Nix store executables.";
      }
      {
        assertion = !(lib.hasPrefix "/nix/store/" cfg.commitUnitsPendingFile);
        message = "services.nixUpdateRemote.commitUnitsPendingFile must be a mutable path.";
      }
      {
        # The broker runs `switch-to-configuration boot` for commits and
        # rollbacks; a sandbox that remounts /boot read-only breaks both.
        assertion =
          let service = config.systemd.services.nix-update-remote.serviceConfig; in
          !(builtins.elem (service.ProtectSystem or false) [ true "yes" "full" "strict" ])
          && !(service.PrivateMounts or false)
          && (service.ReadOnlyPaths or [ ]) == [ ]
          && (service.InaccessiblePaths or [ ]) == [ ];
        message = "nix-update-remote.service must keep /boot writable: no ProtectSystem, PrivateMounts, ReadOnlyPaths or InaccessiblePaths.";
      }
      {
        assertion = lib.hasPrefix "/" cfg.stateDir && !(lib.hasPrefix "/nix/store" cfg.stateDir);
        message = "services.nixUpdateRemote.stateDir must be an absolute mutable path outside /nix/store.";
      }
      {
        assertion = cfg.hookUid > 0 && cfg.hookGid > 0;
        message = "remoteUpdate hooks must run with non-root UID and GID.";
      }
    ];

    users.groups.${cfg.user}.gid = cfg.uid;
    users.groups.${cfg.hookUser}.gid = cfg.hookUid;
    users.users.${cfg.hookUser} = {
      isSystemUser = true;
      uid = cfg.hookUid;
      group = cfg.hookUser;
    };
    users.users.${cfg.user} = {
      isSystemUser = true;
      uid = cfg.uid;
      group = cfg.user;
      home = "/var/empty";
      shell = updaterExe;
      # `!` makes OpenSSH reject even public-key authentication before it can
      # run the restricted login program. `*` is not a valid password hash,
      # while the Match block below also disables every password mechanism.
      hashedPassword = "*";
    };
    environment.shells = [ updaterExe ];

    security.wrappers.nix-update-remote-authorized-keys = {
      source = updaterExe;
      owner = "root";
      group = "root";
      permissions = "u=rwx,g=rx,o=rx";
    };

    services.openssh.extraConfig = ''
      Match User ${cfg.user}
        AuthorizedKeysFile none
        AuthorizedKeysCommand /run/wrappers/bin/nix-update-remote-authorized-keys authorized-keys ${cfg.authorizedKeysFile} %u ${cfg.user}
        AuthorizedKeysCommandUser root
        AuthenticationMethods publickey
        PasswordAuthentication no
        KbdInteractiveAuthentication no
        SetEnv NIX_UPDATE_REMOTE_MODE=${if cfg.artifact.enable then "artifact" else "closure"} NIX_UPDATE_REMOTE_STATIC_KEYS=${staticKeysEnv} NIX_UPDATE_REMOTE_HOST_ID=${cfg.hostId} NIX_UPDATE_REMOTE_REQUIRE_ENVELOPE=${if cfg.requireSignedEnvelope then "1" else "0"} ${runtimeKeysEnv}
        DisableForwarding yes
        PermitTTY no
        PermitUserRC no
        X11Forwarding no
      Match all
    '';
    nix.settings.trusted-public-keys = cfg.trustedPublicKeys;
    nix.settings.max-jobs = lib.mkIf cfg.disableLocalBuilds (lib.mkDefault 0);

    systemd.services.nix-update-remote = {
      description = "Verified NixOS remote switch broker";
      # Activation runs inside this service. Stopping it during its own update
      # would kill activation before reporting and replying to the client.
      restartIfChanged = false;
      stopIfChanged = false;
      wantedBy = [ "multi-user.target" ];
      after = [ "nix-daemon.service" ];
      serviceConfig = {
        Type = "simple";
        User = "root";
        Group = cfg.user;
        UMask = "0007";
        Restart = "on-failure";
        ExecStart = lib.escapeShellArgs (
          [
            updaterExe
            "daemon"
            "--nix"
            (lib.getExe pkgs.nix)
            "--nix-env"
            "${pkgs.nix}/bin/nix-env"
            "--update-uid"
            (toString cfg.uid)
            "--host-id" cfg.hostId
            "--report-queue" cfg.reportQueue
            "--systemctl" "${config.systemd.package}/bin/systemctl"
            "--state-dir" cfg.stateDir
            "--status-file" cfg.statusFile
            "--max-envelope-age-seconds" (toString cfg.maxEnvelopeAgeSeconds)
            "--health-settle-seconds" (toString cfg.health.settleSeconds)
            "--health-timeout-seconds" (toString cfg.health.timeoutSeconds)
            "--restart-command" "${pkgs.systemd}/bin/systemctl"
            "--restart-arg" "try-restart"
            "--restart-arg" "--no-block"
            "--restart-arg" "nix-update-remote.service"
          ]
          ++ lib.optional cfg.requireSignedEnvelope "--require-envelope"
          ++ lib.optionals cfg.artifact.enable (
            [ "--artifact-prepare" updaterExe "--artifact-activate" updaterExe "--reboot-command" "${pkgs.systemd}/bin/systemctl" ]
            ++ lib.concatMap (arg: [ "--artifact-prepare-arg" arg ]) ([ "prepare-erofs" ] ++ artifactArgs)
            ++ lib.concatMap (arg: [ "--artifact-activate-arg" arg ]) ([ "activate-erofs" ] ++ artifactArgs)
          )
          ++ lib.concatMap (unit: [ "--health-unit" unit ]) cfg.health.units
          ++ lib.concatMap (unit: [ "--ignore-failed-unit" unit ]) cfg.health.ignoredUnits
          ++ lib.concatMap (unit: [ "--commit-unit" unit ]) cfg.commitUnits
          ++ lib.optionals (cfg.commitUnits != [ ]) [ "--commit-units-pending" cfg.commitUnitsPendingFile ]
          ++ (if cfg.health.sshListeners != [ ] then
            lib.concatMap (l: [ "--ssh-listener" (formatListener l) ]) cfg.health.sshListeners
          else
            lib.concatMap (port: [ "--ssh-port" (toString port) ]) cfg.health.sshPorts)
          ++ lib.concatMap (key: [ "--trusted-key" key ]) cfg.trustedPublicKeys
          ++ lib.optionals (cfg.trustedPublicKeysFile != null) [
            "--trusted-key-file"
            cfg.trustedPublicKeysFile
          ]
          ++ lib.optionals (cfg.beforeHooks != [ ] || cfg.afterHooks != [ ]) [
            "--hook-uid" (toString cfg.hookUid)
            "--hook-gid" (toString cfg.hookGid)
            "--hook-path" cfg.hookPath
          ]
          ++ lib.concatMap (hook: [ "--before-hook" hook ]) cfg.beforeHooks
          ++ lib.concatMap (hook: [ "--after-hook" hook ]) cfg.afterHooks
        );
      };
    };

    # The login program of the update account, run as that account: what
    # sshd runs for an update, minus the network.
    systemd.services.nix-update-remote-probe = lib.mkIf cfg.probe.enable {
      description = "Probe the update path through the update account's login program";
      after = [ "nix-update-remote.service" ];
      # An update never restarts a running probe: its ping waits for the
      # broker, which answers only once that update is done, so the switch
      # would hang on it until the probe times out and roll back. The probe
      # in flight finishes after the update; its timer starts the new one.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        User = cfg.user;
        Group = cfg.user;
        ExecStart = lib.escapeShellArgs [ config.users.users.${cfg.user}.shell "-c" "ping" ];
        # The broker serves one connection at a time: a probe waits out an
        # update in progress, up to its health timeout and a margin.
        TimeoutStartSec = "${toString (cfg.health.timeoutSeconds + 900)}s";
        CapabilityBoundingSet = "";
        NoNewPrivileges = true;
        PrivateNetwork = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [ "AF_UNIX" ];
      };
    };
    systemd.timers.nix-update-remote-probe = lib.mkIf cfg.probe.enable {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnBootSec = cfg.probe.interval; OnUnitInactiveSec = cfg.probe.interval; };
    };

    systemd.services.system-update-report-delivery = lib.mkIf (cfg.beforeHooks != [ ] || cfg.afterHooks != [ ]) {
      description = "Deliver queued system update notifications";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        # Activation waits only for exec, not for the remote mail transport.
        Type = "exec";
        User = "root";
        UMask = "0077";
        ExecStart = lib.escapeShellArgs (
          [ updaterExe "deliver-reports" "--queue" cfg.reportQueue
            "--hook-uid" (toString cfg.hookUid) "--hook-gid" (toString cfg.hookGid)
            "--hook-path" cfg.hookPath ]
          ++ lib.concatMap (hook: [ "--before-hook" hook ]) cfg.beforeHooks
          ++ lib.concatMap (hook: [ "--after-hook" hook ]) cfg.afterHooks
        );
        # Pending delivery is expected while keys, DNS or mail are unavailable.
        SuccessExitStatus = [ 1 ];
        RuntimeMaxSec = "2min";
      };
    };
    systemd.timers.system-update-report-delivery = lib.mkIf (cfg.beforeHooks != [ ] || cfg.afterHooks != [ ]) {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnBootSec = "10s"; OnUnitInactiveSec = "30s"; };
    };
    systemd.tmpfiles.rules = [
      "d ${builtins.dirOf cfg.authorizedKeysFile} 0700 root root - -"
      "d ${cfg.stateDir} 0700 root root - -"
      "d ${cfg.reportQueue} 0700 root root - -"
      "d /run/nix-update-remote 2750 root ${cfg.user} - -"
    ] ++ lib.optionals cfg.artifact.enable [
      "d ${cfg.artifact.stateRoot} 0700 root root - -"
    ] ++ lib.optional (cfg.trustedPublicKeysFile != null)
      "d ${builtins.dirOf cfg.trustedPublicKeysFile} 0750 root ${cfg.user} - -";

    environment.systemPackages = [ cfg.package ];
  };
}
