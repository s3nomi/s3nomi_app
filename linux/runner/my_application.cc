#include "my_application.h"

#include <cerrno>
#include <cstring>
#include <deque>
#include <flutter_linux/flutter_linux.h>
#include <glib-unix.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#include "flutter/generated_plugin_registrant.h"

namespace s3nomi_ipc {
void ScrubString(std::string* s);
bool IsS3nomiScheme(const char* s, std::size_t len);
bool IsValidDeepLinkUri(const std::string& uri);
bool VerifyPeerUid(int fd);
bool ReadBoundedClientPayload(int client_fd, std::string* out_payload);
bool WriteAllAck(int client_fd, char ack);
bool HasPrimaryIpcListener();
int GetPrimaryIpcListenerFd();
bool TakePendingStartupDeepLink(std::string* out_uri);
void ShutdownPrimaryIpcListener();
}  // namespace s3nomi_ipc

static constexpr const char* kDeepLinkChannelName = "com.s3nomi.app/deep_link";

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  GtkWindow* main_window;
  FlMethodChannel* deep_link_channel;
  gboolean dart_ready;
  std::deque<std::string>* pending_deep_links;
  guint ipc_source_id;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

struct DeepLinkInvokeContext {
  MyApplication* app;
  std::string uri;
};

static void present_primary_window(MyApplication* self) {
  if (self->main_window != nullptr) {
    gtk_window_deiconify(self->main_window);
    gtk_window_present(self->main_window);
  }
}

static void enqueue_pending_deep_link(MyApplication* self,
                                      const std::string& uri,
                                      bool push_front) {
  if (!s3nomi_ipc::IsValidDeepLinkUri(uri)) {
    return;
  }
  if (self->pending_deep_links == nullptr) {
    self->pending_deep_links = new std::deque<std::string>();
  }
  if (push_front) {
    self->pending_deep_links->push_front(uri);
  } else {
    self->pending_deep_links->push_back(uri);
  }
}

static bool pop_pending_deep_link(MyApplication* self, std::string* out_uri) {
  if (out_uri == nullptr || self->pending_deep_links == nullptr ||
      self->pending_deep_links->empty()) {
    return false;
  }
  *out_uri = self->pending_deep_links->front();
  s3nomi_ipc::ScrubString(&self->pending_deep_links->front());
  self->pending_deep_links->pop_front();
  return true;
}

static void scrub_pending_deep_links(MyApplication* self) {
  if (self->pending_deep_links == nullptr) {
    return;
  }
  for (std::string& item : *self->pending_deep_links) {
    s3nomi_ipc::ScrubString(&item);
  }
  self->pending_deep_links->clear();
}

static void deep_link_invoke_finish_cb(GObject* object, GAsyncResult* result,
                                       gpointer user_data) {
  DeepLinkInvokeContext* ctx = static_cast<DeepLinkInvokeContext*>(user_data);
  if (ctx == nullptr) {
    return;
  }
  g_autoptr(GError) error = nullptr;
  g_autoptr(FlMethodResponse) response = fl_method_channel_invoke_method_finish(
      FL_METHOD_CHANNEL(object), result, &error);
  if (response == nullptr || !FL_IS_METHOD_SUCCESS_RESPONSE(response)) {
    // Re-buffer URI at front of FIFO on not-implemented or error so it is not
    // dropped and ordering is preserved.
    if (ctx->app != nullptr) {
      enqueue_pending_deep_link(ctx->app, ctx->uri, true);
    }
  }
  s3nomi_ipc::ScrubString(&ctx->uri);
  if (ctx->app != nullptr) {
    g_object_unref(ctx->app);
    ctx->app = nullptr;
  }
  delete ctx;
}

static void dispatch_or_buffer_deep_link(MyApplication* self,
                                         const std::string& uri) {
  if (!s3nomi_ipc::IsValidDeepLinkUri(uri)) {
    return;
  }
  if (!self->dart_ready || self->deep_link_channel == nullptr) {
    enqueue_pending_deep_link(self, uri, false);
    return;
  }
  DeepLinkInvokeContext* ctx = new DeepLinkInvokeContext();
  ctx->app = MY_APPLICATION(g_object_ref(self));
  ctx->uri = uri;
  g_autoptr(FlValue) arg = fl_value_new_string(uri.c_str());
  fl_method_channel_invoke_method(self->deep_link_channel, "onDeepLink", arg,
                                  nullptr, deep_link_invoke_finish_cb, ctx);
}

static void drain_pending_deep_links(MyApplication* self) {
  if (!self->dart_ready || self->deep_link_channel == nullptr) {
    return;
  }
  std::string next_uri;
  while (pop_pending_deep_link(self, &next_uri)) {
    dispatch_or_buffer_deep_link(self, next_uri);
    s3nomi_ipc::ScrubString(&next_uri);
  }
}

static void deep_link_method_call_cb(FlMethodChannel* /*channel*/,
                                     FlMethodCall* method_call,
                                     gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  g_autoptr(FlMethodResponse) response = nullptr;
  bool should_drain = false;
  if (method != nullptr && std::strcmp(method, "consumeInitialDeepLink") == 0) {
    self->dart_ready = TRUE;
    std::string initial_uri;
    if (pop_pending_deep_link(self, &initial_uri)) {
      g_autoptr(FlValue) value = fl_value_new_string(initial_uri.c_str());
      s3nomi_ipc::ScrubString(&initial_uri);
      response = FL_METHOD_RESPONSE(fl_method_success_response_new(value));
    } else {
      g_autoptr(FlValue) null_value = fl_value_new_null();
      response = FL_METHOD_RESPONSE(fl_method_success_response_new(null_value));
    }
    should_drain = true;
  } else {
    response = FL_METHOD_RESPONSE(fl_method_not_implemented_response_new());
  }
  g_autoptr(GError) error = nullptr;
  if (!fl_method_call_respond(method_call, response, &error)) {
    g_warning("Failed to respond to deep link method call: %s",
              error != nullptr ? error->message : "unknown error");
  }
  if (should_drain) {
    drain_pending_deep_links(self);
  }
}

static gboolean on_ipc_socket_readable(gint fd, GIOCondition condition,
                                       gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if ((condition & (G_IO_ERR | G_IO_HUP)) != 0 &&
      (condition & G_IO_IN) == 0) {
    self->ipc_source_id = 0;
    return G_SOURCE_REMOVE;
  }

  for (;;) {
    const int client_fd =
        ::accept4(fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client_fd < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }

    // Verify peer UID before reading any bytes from the client.
    if (!s3nomi_ipc::VerifyPeerUid(client_fd)) {
      ::close(client_fd);
      continue;
    }

    std::string payload;
    const bool ok = s3nomi_ipc::ReadBoundedClientPayload(client_fd, &payload);
    if (ok && payload == "FOCUS") {
      (void)s3nomi_ipc::WriteAllAck(client_fd, 'K');
      s3nomi_ipc::ScrubString(&payload);
      present_primary_window(self);
    } else if (ok && s3nomi_ipc::IsValidDeepLinkUri(payload)) {
      (void)s3nomi_ipc::WriteAllAck(client_fd, 'K');
      dispatch_or_buffer_deep_link(self, payload);
      s3nomi_ipc::ScrubString(&payload);
      present_primary_window(self);
    } else {
      (void)s3nomi_ipc::WriteAllAck(client_fd, 'R');
      s3nomi_ipc::ScrubString(&payload);
    }
    ::close(client_fd);
  }
  return G_SOURCE_CONTINUE;
}

static void on_main_window_destroyed(GtkWidget* /*widget*/,
                                     gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  self->main_window = nullptr;
}

static char** filter_dart_entrypoint_arguments(gchar** raw_args) {
  if (raw_args == nullptr) {
    return nullptr;
  }
  GPtrArray* kept = g_ptr_array_new();
  for (gchar** p = raw_args; *p != nullptr; ++p) {
    if ((*p)[0] == '\0') {
      continue;
    }
    if (s3nomi_ipc::IsS3nomiScheme(*p, std::strlen(*p))) {
      continue;
    }
    g_ptr_array_add(kept, g_strdup(*p));
  }
  g_ptr_array_add(kept, nullptr);
  return reinterpret_cast<char**>(g_ptr_array_free(kept, FALSE));
}

// Called when first Flutter frame received.
static void first_frame_cb(MyApplication* /*self*/, FlView* view) {
  gtk_widget_show(gtk_widget_get_toplevel(GTK_WIDGET(view)));
}

// Implements GApplication::activate.
static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);

  if (self->main_window != nullptr) {
    present_primary_window(self);
    return;
  }

  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  self->main_window = window;
  g_signal_connect(window, "destroy", G_CALLBACK(on_main_window_destroyed),
                   self);
  gtk_window_set_default_size(window, 1280, 720);

  // If you want to use a header bar, uncomment the following lines.
  // Header bars are commonly used in GNOME based desktop environments and
  // allow additional widgets to be added to the title bar.
  // See https://docs.gtk.org/gtk3/class.HeaderBar.html
  // GtkHeaderBar* header_bar = GTK_HEADER_BAR(gtk_header_bar_new());
  // gtk_widget_show(GTK_WIDGET(header_bar));
  // gtk_header_bar_set_show_close_button(header_bar, TRUE);
  // gtk_window_set_titlebar(window, GTK_WIDGET(header_bar));

  gtk_window_set_title(window, "s3nomi");
  gtk_window_set_default_icon_name(APPLICATION_ID);
  g_autofree gchar* exe_path = g_file_read_link("/proc/self/exe", nullptr);
  if (exe_path != nullptr) {
    g_autofree gchar* exe_dir = g_path_get_dirname(exe_path);
    g_autofree gchar* icon_path =
        g_build_filename(exe_dir, "data", APPLICATION_ID ".png", nullptr);
    if (g_file_test(icon_path, G_FILE_TEST_IS_REGULAR)) {
      (void)gtk_window_set_icon_from_file(window, icon_path, nullptr);
    }
  }

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);

  FlView* view = fl_view_new(project);
  GdkRGBA background_color;
  // Background defaults to black, override it here if necessary, e.g. #00000000
  // for transparent.
  gdk_rgba_parse(&background_color, "#000000");
  fl_view_set_background_color(view, &background_color);
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));

  // Show the window when Flutter renders.
  // Requires the view to be realized so we can start rendering.
  g_signal_connect_swapped(view, "first-frame", G_CALLBACK(first_frame_cb),
                           self);
  gtk_widget_realize(GTK_WIDGET(view));

  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  std::string startup_uri;
  if (s3nomi_ipc::TakePendingStartupDeepLink(&startup_uri)) {
    enqueue_pending_deep_link(self, startup_uri, false);
    s3nomi_ipc::ScrubString(&startup_uri);
  }

  FlBinaryMessenger* messenger =
      fl_engine_get_binary_messenger(fl_view_get_engine(view));
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  self->deep_link_channel = fl_method_channel_new(
      messenger, kDeepLinkChannelName, FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      self->deep_link_channel, deep_link_method_call_cb, self, nullptr);

  if (self->ipc_source_id == 0 && s3nomi_ipc::HasPrimaryIpcListener()) {
    self->ipc_source_id = g_unix_fd_add(
        s3nomi_ipc::GetPrimaryIpcListenerFd(),
        static_cast<GIOCondition>(G_IO_IN | G_IO_ERR | G_IO_HUP),
        on_ipc_socket_readable, self);
  }

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

// Implements GApplication::local_command_line.
static gboolean my_application_local_command_line(GApplication* application,
                                                  gchar*** arguments,
                                                  int* exit_status) {
  MyApplication* self = MY_APPLICATION(application);
  // Strip out binary name, empty scrubbed slots, and any s3nomi:// deep link
  // arguments so unzeroizable Dart VM List<String> args never receive secrets.
  if (*arguments != nullptr && (*arguments)[0] != nullptr) {
    self->dart_entrypoint_arguments =
        filter_dart_entrypoint_arguments(*arguments + 1);
  }

  g_autoptr(GError) error = nullptr;
  if (!g_application_register(application, nullptr, &error)) {
    g_warning("Failed to register: %s", error->message);
    *exit_status = 1;
    return TRUE;
  }

  g_application_activate(application);
  *exit_status = 0;

  return TRUE;
}

// Implements GApplication::startup.
static void my_application_startup(GApplication* application) {
  G_APPLICATION_CLASS(my_application_parent_class)->startup(application);
}

// Implements GApplication::shutdown.
static void my_application_shutdown(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);
  if (self->ipc_source_id != 0) {
    g_source_remove(self->ipc_source_id);
    self->ipc_source_id = 0;
  }
  if (self->deep_link_channel != nullptr) {
    fl_method_channel_set_method_call_handler(self->deep_link_channel, nullptr,
                                              nullptr, nullptr);
  }
  scrub_pending_deep_links(self);
  s3nomi_ipc::ShutdownPrimaryIpcListener();
  G_APPLICATION_CLASS(my_application_parent_class)->shutdown(application);
}

// Implements GObject::dispose.
static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  if (self->ipc_source_id != 0) {
    g_source_remove(self->ipc_source_id);
    self->ipc_source_id = 0;
  }
  if (self->deep_link_channel != nullptr) {
    fl_method_channel_set_method_call_handler(self->deep_link_channel, nullptr,
                                              nullptr, nullptr);
    g_clear_object(&self->deep_link_channel);
  }
  if (self->pending_deep_links != nullptr) {
    scrub_pending_deep_links(self);
    delete self->pending_deep_links;
    self->pending_deep_links = nullptr;
  }
  self->dart_ready = FALSE;
  self->main_window = nullptr;
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  s3nomi_ipc::ShutdownPrimaryIpcListener();
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_APPLICATION_CLASS(klass)->local_command_line =
      my_application_local_command_line;
  G_APPLICATION_CLASS(klass)->startup = my_application_startup;
  G_APPLICATION_CLASS(klass)->shutdown = my_application_shutdown;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {
  self->dart_entrypoint_arguments = nullptr;
  self->main_window = nullptr;
  self->deep_link_channel = nullptr;
  self->dart_ready = FALSE;
  self->pending_deep_links = nullptr;
  self->ipc_source_id = 0;
}

MyApplication* my_application_new() {
  // Set the program name to the application ID, which helps various systems
  // like GTK and desktop environments map this running application to its
  // corresponding .desktop file. This ensures better integration by allowing
  // the application to be recognized beyond its binary name.
  g_set_prgname(APPLICATION_ID);
  g_set_application_name("s3nomi");

  // Keep GTK non-unique so D-Bus single-instance activation never receives
  // command-line URIs; single-instance enforcement runs over SO_PEERCRED
  // verified AF_UNIX ipc.sock in main.cc.
  return MY_APPLICATION(g_object_new(my_application_get_type(),
                                     "application-id", APPLICATION_ID, "flags",
                                     G_APPLICATION_NON_UNIQUE, nullptr));
}
