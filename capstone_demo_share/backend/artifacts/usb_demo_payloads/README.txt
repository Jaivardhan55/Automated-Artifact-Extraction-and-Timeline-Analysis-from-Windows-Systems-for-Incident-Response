USB Attack Demo Pack - Safe Payloads

Copy this folder to your test pendrive.

Recommended demo sequence:
1. Plug the pendrive into the Windows VM/host while the dashboard is open.
2. Run 01_usb_file_drop.cmd
3. Run 02_usb_registry_persistence.cmd
4. Run 03_usb_process_launch.cmd
5. Run 04_usb_collection_sim.cmd
6. Optionally run 05_usb_cleanup_demo.cmd to remove the benign Run key.
7. Unplug the pendrive.
8. In the dashboard, open USB Monitor and click Reconstruct Device Activity.

Notes:
- These scripts are benign. They write local demo markers, optionally create a Run key pointing to notepad.exe, and log actions to %LOCALAPPDATA%\DFIRUsbDemo\activity.jsonl.
- The monitor records USB insert/remove and command-line execution from removable drives in near real time.
