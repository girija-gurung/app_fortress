/// Production-grade App Security & Anti-Reverse Engineering Module
/// 
/// Provides comprehensive multi-layer protection:
/// - Transport: SSL Certificate Pinning (MITM protection)
/// - Runtime: Anti-Debug (Frida, LLDB, GDB, ptrace, sysctl)
/// - Binary: ProGuard + Native C code (decompilation protection)
/// - Strings: XOR encryption (static analysis protection)
/// - Integrity: Play Integrity API + App Attest (tampering protection)
/// - Environment: Root/Jailbreak/Emulator detection
library app_fortress;

// Core
export 'src/core/config.dart';
export 'src/core/constants.dart';
export 'src/core/errors.dart';
export 'src/core/logger.dart';

// Domain
export 'src/domain/entities/attestation.dart';
export 'src/domain/entities/device_info.dart';
export 'src/domain/entities/security_status.dart';
export 'src/domain/entities/threat.dart';
export 'src/domain/repositories/security_repository.dart';
export 'src/domain/usecases/verify_security.dart';

// Data
export 'src/data/datasources/local_security_datasource.dart';
export 'src/data/datasources/remote_security_datasource.dart';
export 'src/data/repositories/security_repository_impl.dart';

// Presentation
export 'src/presentation/security_service.dart';
export 'src/presentation/widgets/security_gate.dart';

// Protection (Anti-Reverse Engineering)
export 'src/protection/ssl_pinning.dart';
export 'src/protection/anti_debug.dart';
export 'src/protection/string_encryption.dart';
export 'src/protection/protection_manager.dart';
