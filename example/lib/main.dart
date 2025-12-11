import 'package:flutter/material.dart';
import 'package:app_fortress/app_fortress.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  // Configure App Fortress (replace with your Google Cloud project number)
  await AppFortress.configure(
    cloudProjectNumber: 123456789, // Your GCP project number for Play Integrity
  );

  runApp(const MyApp());
}

class MyApp extends StatelessWidget {
  const MyApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'App Fortress Example',
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: Colors.indigo),
        useMaterial3: true,
      ),
      // Wrap your app with SecurityGate for automatic security checks
      home: SecurityGate(
        onSecurityCheckFailed: (status) {
          debugPrint('Security check failed: ${status.threats}');
        },
        onSecurityCheckPassed: (status) {
          debugPrint('Security check passed!');
        },
        child: const HomePage(),
      ),
    );
  }
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  String _platformVersion = 'Unknown';
  DeviceSecurityInfo? _deviceInfo;
  SecurityStatus? _securityStatus;
  bool _isLoading = false;

  @override
  void initState() {
    super.initState();
    _loadPlatformVersion();
  }

  Future<void> _loadPlatformVersion() async {
    final version = await AppFortress.getPlatformVersion();
    setState(() => _platformVersion = version ?? 'Unknown');
  }

  Future<void> _runSecurityCheck() async {
    setState(() => _isLoading = true);

    try {
      final status = await AppFortress.runSecurityCheck();
      setState(() => _securityStatus = status);
    } catch (e) {
      _showError('Security check failed: $e');
    } finally {
      setState(() => _isLoading = false);
    }
  }

  Future<void> _getDeviceInfo() async {
    setState(() => _isLoading = true);

    try {
      final info = await AppFortress.getDeviceSecurityInfo();
      setState(() => _deviceInfo = info);
    } catch (e) {
      _showError('Failed to get device info: $e');
    } finally {
      setState(() => _isLoading = false);
    }
  }

  Future<void> _requestAttestation() async {
    setState(() => _isLoading = true);

    try {
      // In production, get this nonce from your server
      final nonce = DateTime.now().millisecondsSinceEpoch.toString();
      final result = await AppFortress.requestAttestation(nonce: nonce);

      _showSuccess('Attestation successful!\n\nToken: ${result.token.substring(0, 50)}...');
    } on AttestationException catch (e) {
      _showError('Attestation failed: ${e.message}');
    } catch (e) {
      _showError('Attestation error: $e');
    } finally {
      setState(() => _isLoading = false);
    }
  }

  Future<void> _checkIndividualSecurity() async {
    setState(() => _isLoading = true);

    try {
      final results = await Future.wait([
        AppFortress.isRooted(),
        AppFortress.isEmulator(),
        AppFortress.isDebuggerAttached(),
        AppFortress.isHookingDetected(),
      ]);

      showDialog(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Security Checks'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _buildCheckRow('Root/Jailbreak', results[0]),
              _buildCheckRow('Emulator/Simulator', results[1]),
              _buildCheckRow('Debugger Attached', results[2]),
              _buildCheckRow('Hooking Detected', results[3]),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('OK'),
            ),
          ],
        ),
      );
    } catch (e) {
      _showError('Check failed: $e');
    } finally {
      setState(() => _isLoading = false);
    }
  }

  Widget _buildCheckRow(String label, bool detected) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        children: [
          Icon(
            detected ? Icons.warning : Icons.check_circle,
            color: detected ? Colors.orange : Colors.green,
            size: 20,
          ),
          const SizedBox(width: 8),
          Text(label),
          const Spacer(),
          Text(
            detected ? 'DETECTED' : 'OK',
            style: TextStyle(
              color: detected ? Colors.orange : Colors.green,
              fontWeight: FontWeight.bold,
            ),
          ),
        ],
      ),
    );
  }

  void _showError(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), backgroundColor: Colors.red),
    );
  }

  void _showSuccess(String message) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: const Row(
          children: [
            Icon(Icons.check_circle, color: Colors.green),
            SizedBox(width: 8),
            Text('Success'),
          ],
        ),
        content: Text(message),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('App Fortress Demo'),
        backgroundColor: Theme.of(context).colorScheme.inversePrimary,
      ),
      body: _isLoading
          ? const Center(child: CircularProgressIndicator())
          : SingleChildScrollView(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  // Platform Info Card
                  Card(
                    child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text('Platform', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                          const SizedBox(height: 8),
                          Text(_platformVersion),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),

                  // Action Buttons
                  const Text('Security Actions', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                  const SizedBox(height: 8),

                  ElevatedButton.icon(
                    onPressed: _runSecurityCheck,
                    icon: const Icon(Icons.security),
                    label: const Text('Run Full Security Check'),
                  ),
                  const SizedBox(height: 8),

                  ElevatedButton.icon(
                    onPressed: _checkIndividualSecurity,
                    icon: const Icon(Icons.checklist),
                    label: const Text('Individual Security Checks'),
                  ),
                  const SizedBox(height: 8),

                  ElevatedButton.icon(
                    onPressed: _getDeviceInfo,
                    icon: const Icon(Icons.phone_android),
                    label: const Text('Get Device Info'),
                  ),
                  const SizedBox(height: 8),

                  ElevatedButton.icon(
                    onPressed: _requestAttestation,
                    icon: const Icon(Icons.verified_user),
                    label: const Text('Request Attestation'),
                  ),
                  const SizedBox(height: 16),

                  // Security Status Card
                  if (_securityStatus != null) ...[
                    const Text('Security Status', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 8),
                    Card(
                      color: _securityStatus!.isSecure ? Colors.green[50] : Colors.red[50],
                      child: Padding(
                        padding: const EdgeInsets.all(16),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                Icon(
                                  _securityStatus!.isSecure ? Icons.shield : Icons.shield_outlined,
                                  color: _securityStatus!.isSecure ? Colors.green : Colors.red,
                                ),
                                const SizedBox(width: 8),
                                Text(
                                  _securityStatus!.isSecure ? 'SECURE' : 'THREATS DETECTED',
                                  style: TextStyle(
                                    fontWeight: FontWeight.bold,
                                    color: _securityStatus!.isSecure ? Colors.green : Colors.red,
                                  ),
                                ),
                              ],
                            ),
                            if (_securityStatus!.threats.isNotEmpty) ...[
                              const SizedBox(height: 8),
                              const Divider(),
                              const Text('Threats:', style: TextStyle(fontWeight: FontWeight.bold)),
                              ..._securityStatus!.threats.map((t) => Padding(
                                    padding: const EdgeInsets.only(top: 4),
                                    child: Text('• ${t.code}: ${t.message}'),
                                  )),
                            ],
                          ],
                        ),
                      ),
                    ),
                  ],

                  // Device Info Card
                  if (_deviceInfo != null) ...[
                    const SizedBox(height: 16),
                    const Text('Device Info', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
                    const SizedBox(height: 8),
                    Card(
                      child: Padding(
                        padding: const EdgeInsets.all(16),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            _infoRow('Platform', _deviceInfo!.platform),
                            _infoRow('Model', _deviceInfo!.model ?? 'Unknown'),
                            _infoRow('OS Version', _deviceInfo!.osVersion ?? 'Unknown'),
                            _infoRow('App Version', _deviceInfo!.appVersion ?? 'Unknown'),
                            _infoRow('Package', _deviceInfo!.packageName ?? 'Unknown'),
                            _infoRow('Install Source', _deviceInfo!.installSource ?? 'Unknown'),
                            const Divider(),
                            _statusRow('Rooted', _deviceInfo!.isRooted),
                            _statusRow('Emulator', _deviceInfo!.isEmulator),
                            _statusRow('Debugger', _deviceInfo!.isDebuggerAttached),
                            _statusRow('Hooking', _deviceInfo!.isHookingDetected),
                            _statusRow('Debuggable', _deviceInfo!.isDebuggable),
                          ],
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
    );
  }

  Widget _infoRow(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(label, style: const TextStyle(color: Colors.grey)),
          Text(value),
        ],
      ),
    );
  }

  Widget _statusRow(String label, bool value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Text(label),
          Icon(
            value ? Icons.warning : Icons.check,
            color: value ? Colors.orange : Colors.green,
            size: 20,
          ),
        ],
      ),
    );
  }
}
