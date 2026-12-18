# hyperf

Same API as plain PHP. Coroutine-safe as long as you avoid global mutable crypto state (0.2 already does).  
CPU-heavy SM2/SM4 on large bodies: offload to task processes so the event loop stays free.
