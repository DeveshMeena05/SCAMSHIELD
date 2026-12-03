# Windows notification bridge — planned
A native Windows App SDK helper is required for supported notification-listener APIs and user consent. This repository does not pretend a generic Python script can access all Windows notifications.

Plan: packaged C# helper -> OS-supported permission flow -> minimal normalized JSON -> authenticated local IPC. Notification dismissal must be distinguished from deleting the original email/chat. Review current Windows App SDK requirements before implementation.
