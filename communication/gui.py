"""User-to-user Tkinter client for the multi-client Secure Chat server.

Run: python -m communication.gui (or python communication/gui.py) after starting the server.
Uses the server's SecureChannel wire protocol and existing team modules.
"""
import queue
import socket
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk, scrolledtext, messagebox

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from communication.server import SecureChannel, PORT, MAX_MESSAGE_LENGTH
from communication.key_exchange import client_key_exchange
from communication.auth_handler import send_auth_packet, receive_auth_packet


class NetworkJob:
    """Perform socket operations off the Tkinter main thread."""
    def __init__(self, events):
        self.events = events
        self.outgoing = queue.Queue()
        self.stopped = threading.Event()
        self.conn = None
        self.lock = threading.Lock()

    def emit(self, kind, value=None):
        self.events.put((self, kind, value))

    def close(self):
        self.stopped.set()
        self.outgoing.put(None)
        with self.lock:
            if self.conn is not None:
                try:
                    self.conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.conn.close()

    def send(self, data):
        if not self.stopped.is_set():
            self.outgoing.put(data)

    def send_loop(self, channel):
        try:
            while not self.stopped.is_set():
                data = self.outgoing.get()
                if data is None or self.stopped.is_set():
                    return
                channel.send(data)
        except Exception as exc:
            if not self.stopped.is_set():
                self.emit("error", "Send failed: " + str(exc))
            self.close()

    def run(self, host, action, username, password):
        try:
            conn = socket.create_connection((host, PORT), timeout=30)
            with self.lock:
                if self.stopped.is_set():
                    conn.close()
                    return
                self.conn = conn
            self.emit("log", "TCP connection established")
            key = client_key_exchange(conn)
            self.emit("log", "RSA key exchange complete; AES session key established")
            send_auth_packet(conn, {"action": action, "username": username,
                                    "password": password}, key, b"login-request")
            response = receive_auth_packet(conn, key, b"login-response")
            if response.get("status") != "success":
                self.emit("rejected", response.get("message", "Authentication failed."))
                return
            if action == "signup":
                self.emit("registered", response.get("message", "Account created."))
                return
            # The server expects length-prefixed JSON with direction and sequence.
            channel = SecureChannel(conn, key, "client")
            conn.settimeout(None)
            self.emit("logged_in", response["username"])
            self.emit("log", "Authentication successful")
            threading.Thread(target=self.send_loop, args=(channel,), daemon=True).start()
            self.send({"type": "list_users"})
            while not self.stopped.is_set():
                packet = channel.receive()
                self.emit("packet", packet)
                if packet.get("type") == "logout":
                    return
        except Exception as exc:
            if not self.stopped.is_set():
                self.emit("error", str(exc) or type(exc).__name__)
        finally:
            self.close()
            self.emit("closed")


class SecureChatApp:
    def __init__(self, root):
        self.root = root
        root.title("Secure Chat | CSE461")
        root.geometry("880x630")
        root.minsize(690, 520)
        root.configure(bg="#edf3f2")
        self.events = queue.Queue()
        self.job = None
        self.username = None
        self.selected = None
        self.online = []
        self.history = {}
        self.activity = []
        self.host = tk.StringVar(value="127.0.0.1")
        self.status = tk.StringVar(value="Start server.py before connecting.")
        self.style = ttk.Style(root)
        self.style.theme_use("clam")
        self.style.configure("TButton", padding=8, font=("Segoe UI", 10))
        self.style.configure("TLabel", font=("Segoe UI", 10))
        self.style.configure("TEntry", padding=6)
        self.style.configure("Accent.TButton", background="#176b50", foreground="white")
        self.style.map("Accent.TButton", background=[("active", "#125941")])
        self.style.configure("Title.TLabel", font=("Segoe UI", 22, "bold"), foreground="#173b38")
        self.body = ttk.Frame(root, padding=20)
        self.body.pack(fill="both", expand=True)
        ttk.Label(root, textvariable=self.status, padding=(12, 7), wraplength=820).pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.shutdown)
        self.show_auth("login")
        root.after(80, self.poll_events)
        root.after(2500, self.refresh_online)

    def clear(self):
        for widget in self.body.winfo_children():
            widget.destroy()

    def show_auth(self, mode, prefill=""):
        self.clear()
        self.mode = mode
        self.username = None
        self.selected = None
        frame = ttk.Frame(self.body, padding=28)
        frame.place(relx=.5, rely=.5, anchor="center", width=420)
        ttk.Label(frame, text="SECURE CHAT", style="Title.TLabel").pack(pady=(0, 6))
        title = "Welcome back" if mode == "login" else "Create your account"
        ttk.Label(frame, text=title, font=("Segoe UI", 14)).pack(pady=(0, 18))
        ttk.Label(frame, text="Server IP address").pack(anchor="w")
        ttk.Entry(frame, textvariable=self.host).pack(fill="x", pady=(3, 12))
        ttk.Label(frame, text="Username").pack(anchor="w")
        self.user_entry = ttk.Entry(frame)
        self.user_entry.pack(fill="x", pady=(3, 12))
        self.user_entry.insert(0, prefill)
        ttk.Label(frame, text="Password").pack(anchor="w")
        self.pass_entry = ttk.Entry(frame, show="*")
        self.pass_entry.pack(fill="x", pady=(3, 12))
        self.confirm_entry = None
        if mode == "signup":
            ttk.Label(frame, text="Confirm password").pack(anchor="w")
            self.confirm_entry = ttk.Entry(frame, show="*")
            self.confirm_entry.pack(fill="x", pady=(3, 12))
        self.submit_button = ttk.Button(frame, text="Log In" if mode == "login" else "Sign Up",
                                        style="Accent.TButton", command=self.submit_auth)
        self.submit_button.pack(fill="x", pady=(5, 10))
        self.switch_button = ttk.Button(frame,
            text="Don't have an account? Sign Up" if mode == "login" else "Already have an account? Log In",
            command=lambda: self.show_auth("signup" if mode == "login" else "login"))
        self.switch_button.pack(fill="x")
        self.user_entry.focus_set()

    def submit_auth(self):
        if self.job is not None:
            return
        username = self.user_entry.get().strip()
        password = self.pass_entry.get()
        host = self.host.get().strip()
        if not host or not username or not password:
            messagebox.showwarning("Missing information", "Enter server IP, username and password.")
            return
        if self.confirm_entry is not None and password != self.confirm_entry.get():
            messagebox.showwarning("Sign Up", "Passwords do not match.")
            return
        self.pending_username = username
        self.activity = []
        self.status.set("Connecting and verifying credentials...")
        self.submit_button.state(["disabled"])
        self.switch_button.state(["disabled"])
        self.pass_entry.delete(0, "end")
        if self.confirm_entry is not None:
            self.confirm_entry.delete(0, "end")
        self.job = NetworkJob(self.events)
        threading.Thread(target=self.job.run, args=(host, self.mode, username, password), daemon=True).start()

    def show_chat(self):
        self.clear()
        top = ttk.Frame(self.body)
        top.pack(fill="x", pady=(0, 12))
        ttk.Label(top, text="Secure Chat", style="Title.TLabel").pack(side="left")
        ttk.Button(top, text="Log Out", command=self.logout).pack(side="right")
        ttk.Label(top, text="Signed in as " + self.username).pack(side="right", padx=12)
        panel = ttk.Panedwindow(self.body, orient="horizontal")
        panel.pack(fill="both", expand=True)
        sidebar = ttk.Frame(panel, padding=8)
        main = ttk.Frame(panel, padding=8)
        panel.add(sidebar, weight=1)
        panel.add(main, weight=4)
        ttk.Label(sidebar, text="Online Users", font=("Segoe UI", 13, "bold")).pack(anchor="w")
        ttk.Button(sidebar, text="Refresh", command=self.request_users).pack(fill="x", pady=8)
        self.users_box = tk.Listbox(sidebar, width=22, exportselection=False, font=("Segoe UI", 12),
                                    selectbackground="#176b50", activestyle="none")
        self.users_box.pack(fill="both", expand=True)
        self.users_box.bind("<<ListboxSelect>>", self.select_user)
        self.chat_title = ttk.Label(main, text="Select an online user", font=("Segoe UI", 15, "bold"))
        self.chat_title.pack(anchor="w", pady=(0, 8))
        self.chat_view = scrolledtext.ScrolledText(main, height=12, state="disabled", wrap="word", font=("Segoe UI", 11))
        self.chat_view.pack(fill="both", expand=True)
        self.chat_view.tag_configure("mine", foreground="#176b50", justify="right", spacing1=5)
        self.chat_view.tag_configure("theirs", foreground="#173b38", spacing1=5)
        compose = ttk.Frame(main)
        compose.pack(fill="x", pady=8)
        self.message_entry = ttk.Entry(compose)
        self.message_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.message_entry.bind("<Return>", lambda event: self.send_message())
        ttk.Button(compose, text="Send", style="Accent.TButton", command=self.send_message).pack(side="right")
        ttk.Label(main, text="Security Activity", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        self.security_view = scrolledtext.ScrolledText(main, height=5, state="disabled", wrap="word", font=("Consolas", 9))
        self.security_view.pack(fill="x", pady=(4, 0))
        for line in self.activity:
            self.append_text(self.security_view, line + "\n")
        self.status.set("Authenticated | Encrypted connection to server")

    @staticmethod
    def append_text(widget, text, tag=None):
        widget.configure(state="normal")
        if tag:
            widget.insert("end", text, tag)
        else:
            widget.insert("end", text)
        widget.configure(state="disabled")
        widget.see("end")

    def log(self, text):
        self.activity.append(text)
        if self.username is not None and hasattr(self, "security_view"):
            self.append_text(self.security_view, text + "\n")

    def request_users(self):
        if self.job is not None and self.username is not None:
            self.job.send({"type": "list_users"})

    def refresh_online(self):
        self.request_users()
        self.root.after(2500, self.refresh_online)

    def update_users(self, users):
        names = sorted(users)
        if names != self.online:
            self.online = names
            self.users_box.delete(0, "end")
            for name in names:
                self.users_box.insert("end", name)
            if self.selected in names:
                self.users_box.selection_set(names.index(self.selected))
        self.update_title()

    def select_user(self, event=None):
        selection = self.users_box.curselection()
        if selection:
            self.selected = self.users_box.get(selection[0])
            self.render_chat()

    def update_title(self):
        if self.selected:
            suffix = "Online" if self.selected in self.online else "Offline"
            self.chat_title.configure(text=f"{self.selected}  |  {suffix}")
        else:
            self.chat_title.configure(text="Select an online user")

    def render_chat(self):
        self.update_title()
        self.chat_view.configure(state="normal")
        self.chat_view.delete("1.0", "end")
        self.chat_view.configure(state="disabled")
        for sender, message in self.history.get(self.selected, []):
            mine = sender == self.username
            self.append_text(self.chat_view, f"{'You' if mine else sender}: {message}\n", "mine" if mine else "theirs")

    def send_message(self):
        if not self.selected or self.selected not in self.online:
            self.status.set("Select an online recipient first.")
            return
        message = self.message_entry.get()
        if not message.strip():
            return
        if len(message) > MAX_MESSAGE_LENGTH:
            self.status.set(f"Message exceeds {MAX_MESSAGE_LENGTH} characters.")
            return
        if self.job is not None:
            self.job.send({"type": "chat", "to": self.selected, "message": message})
            self.message_entry.delete(0, "end")
            self.status.set("Sending encrypted message...")

    def handle_packet(self, data):
        action = data.get("type")
        if action == "users":
            self.update_users(data["users"])
            return
        # SecureChannel.receive already verified AES-GCM, SHA-256 and sequence.
        if action in ("chat", "sent"):
            peer = data["from"] if action == "chat" else data["to"]
            sender = peer if action == "chat" else self.username
            self.history.setdefault(peer, []).append((sender, data["message"]))
            if self.selected is None:
                self.selected = peer
                if peer in self.online:
                    self.users_box.selection_set(self.online.index(peer))
            if self.selected == peer:
                self.render_chat()
            self.log("AES-GCM + SHA-256 verification passed; sequence accepted")
            self.status.set("Message forwarded by server" if action == "sent" else f"New message from {peer}")
        elif action == "error":
            self.status.set(data.get("message", "Request failed"))
            messagebox.showwarning("Secure Chat", self.status.get())
        elif action == "logout":
            self.status.set("Logged out.")

    def logout(self):
        # Closing the connection also revokes its token on the server.
        if self.job is not None:
            self.job.close()
            self.job = None
        old_username = self.username or ""
        self.history = {}
        self.online = []
        self.show_auth("login", old_username)
        self.status.set("Logged out.")

    def poll_events(self):
        try:
            while True:
                job, kind, value = self.events.get_nowait()
                if job is not self.job:
                    continue
                if kind == "log":
                    self.log(value)
                elif kind == "registered":
                    self.job = None
                    self.show_auth("login", self.pending_username)
                    self.status.set(value)
                    messagebox.showinfo("Sign Up", value)
                elif kind == "logged_in":
                    self.username = value
                    self.history = {}
                    self.online = []
                    self.show_chat()
                elif kind == "packet":
                    self.handle_packet(value)
                elif kind in ("rejected", "error"):
                    self.status.set(value)
                    messagebox.showerror("Secure Chat", value)
                elif kind == "closed":
                    was_logged_in = self.username is not None
                    previous = self.username or self.pending_username
                    self.job = None
                    if was_logged_in:
                        self.history = {}
                        self.online = []
                        self.show_auth("login", previous)
                        self.status.set("Disconnected. Log in again to continue.")
                    else:
                        self.submit_button.state(["!disabled"])
                        self.switch_button.state(["!disabled"])
        except queue.Empty:
            pass
        self.root.after(80, self.poll_events)

    def shutdown(self):
        if self.job is not None:
            self.job.close()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    SecureChatApp(root)
    root.mainloop()
