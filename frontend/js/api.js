/* api.js - every call to the SecuScan backend goes through here.
 *
 * The server requires the X-Requested-With header on state-changing requests as
 * a simple CSRF guard, so we add it to every request. Errors always arrive as
 * {"error": "..."} and are turned into ApiError objects with a readable message.
 */
(function () {
  "use strict";

  var API_BASE = "/api";

  function ApiError(message, status, data) {
    this.name = "ApiError";
    this.message = message;
    this.status = status;
    this.data = data;
  }
  ApiError.prototype = Object.create(Error.prototype);
  ApiError.prototype.constructor = ApiError;

  function fallbackMessage(status) {
    if (status === 401) return "Please log in to continue.";
    if (status === 403) return "You do not have permission to do that.";
    if (status === 404) return "That item could not be found.";
    if (status === 409) return "That action conflicts with existing data.";
    if (status === 429) return "Too many requests. Please wait and try again.";
    if (status >= 500) return "The server ran into a problem. Try again in a moment.";
    return "The request failed. Please try again.";
  }

  async function request(path, options) {
    options = options || {};
    var settings = {
      method: options.method || "GET",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "X-Requested-With": "SecuScan"
      }
    };

    if (options.body !== undefined) {
      settings.headers["Content-Type"] = "application/json";
      settings.body = JSON.stringify(options.body);
    }

    var response;
    try {
      response = await fetch(API_BASE + path, settings);
    } catch (err) {
      throw new ApiError(
        "Cannot reach the SecuScan server. Check that it is running and try again.",
        0,
        null
      );
    }

    if (response.status === 204) return null;

    var contentType = response.headers.get("content-type") || "";
    var data = null;
    if (contentType.indexOf("application/json") !== -1) {
      data = await response.json().catch(function () {
        return null;
      });
    } else {
      data = await response.text().catch(function () {
        return null;
      });
    }

    if (!response.ok) {
      var message =
        data && typeof data === "object" && data.error
          ? data.error
          : fallbackMessage(response.status);

      if (response.status === 401 && !options.skipAuthEvent) {
        document.dispatchEvent(new CustomEvent("secuscan:unauthorized"));
      }
      throw new ApiError(message, response.status, data);
    }

    return data;
  }

  window.SecuScan = window.SecuScan || {};

  window.SecuScan.api = {
    ApiError: ApiError,
    request: request,

    auth: {
      register: function (payload) {
        return request("/auth/register", { method: "POST", body: payload });
      },
      login: function (email, password) {
        return request("/auth/login", {
          method: "POST",
          body: { email: email, password: password },
          skipAuthEvent: true
        });
      },
      logout: function () {
        return request("/auth/logout", { method: "POST", body: {} });
      },
      me: function () {
        return request("/auth/me", { skipAuthEvent: true });
      },
      update: function (payload) {
        return request("/auth/me", { method: "PATCH", body: payload });
      }
    },

    scans: {
      create: function (targetUrl, scanType) {
        return request("/scans", {
          method: "POST",
          body: { target_url: targetUrl, authorized: true, scan_type: scanType || "normal" }
        });
      },
      list: function (page, perPage, query, status) {
        page = page || 1;
        perPage = perPage || 10;
        var path = "/scans?page=" + page + "&per_page=" + perPage;
        if (status) path += "&status=" + encodeURIComponent(status);
        if (query) path += "&q=" + encodeURIComponent(query);
        return request(path);
      },
      dashboard: function () {
        return request("/scans/dashboard");
      },
      get: function (scanId) {
        return request("/scans/" + encodeURIComponent(scanId));
      },
      remove: function (scanId) {
        return request("/scans/" + encodeURIComponent(scanId), {
          method: "DELETE",
          body: {}
        });
      },
      reportUrl: function (scanId) {
        return API_BASE + "/scans/" + encodeURIComponent(scanId) + "/report.pdf";
      }
    },

    subscriptions: {
      me: function () {
        return request("/subscriptions/me");
      },
      checkout: function () {
        return request("/subscriptions/checkout", {
          method: "POST",
          body: { plan: "pro" }
        });
      },
      cancel: function () {
        return request("/subscriptions/cancel", { method: "POST", body: {} });
      }
    },

    admin: {
      stats: function () {
        return request("/admin/stats");
      },
      users: function (page, perPage, query) {
        page = page || 1;
        perPage = perPage || 20;
        var path = "/admin/users?page=" + page + "&per_page=" + perPage;
        if (query) path += "&q=" + encodeURIComponent(query);
        return request(path);
      },
      scans: function (page, perPage, query, status) {
        page = page || 1;
        perPage = perPage || 20;
        var path = "/admin/scans?page=" + page + "&per_page=" + perPage;
        if (status) path += "&status=" + encodeURIComponent(status);
        if (query) path += "&q=" + encodeURIComponent(query);
        return request(path);
      },
      auditLogs: function (page, perPage) {
        page = page || 1;
        perPage = perPage || 20;
        return request("/admin/audit-logs?page=" + page + "&per_page=" + perPage);
      },
      bulkUsers: function (userIds, action) {
        return request("/admin/users/bulk", { method: "POST", body: { user_ids: userIds, action: action } });
      },
      userDetail: function (userId) {
        return request("/admin/users/" + encodeURIComponent(userId));
      },
      updateUser: function (userId, payload) {
        return request("/admin/users/" + encodeURIComponent(userId), {
          method: "PATCH",
          body: payload
        });
      },
      reportUrl: function (userId) {
        return API_BASE + "/admin/users/" + encodeURIComponent(userId) + "/report.pdf";
      }
    }
  };
})();

