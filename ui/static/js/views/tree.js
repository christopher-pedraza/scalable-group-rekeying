// The tree at one epoch.

import { api, badge, checkbox, h, keyName, query, select, who } from "../dom.js";
import { exportButtons } from "../export.js";
import { legend, treeView, wrapArrows } from "../tree.js";
import { epochPicker, memberOptions } from "./common.js";

export async function treePage(app, root) {
  const epoch = app.epoch();
  const member = app.ui.member;
  const data = await api(`/api/snapshot?${query({ epoch, viewer: member })}`);
  const { snapshot, group } = data;
  if (app.ui.treeView.epoch !== epoch) app.ui.treeView = { epoch };

  const entry = app.state.timeline[epoch];
  const holder = h("div", {});
  holder.append(
    treeView(snapshot, {
      toggled: app.ui.toggled,
      view: app.ui.treeView,
      member,
      groupKey: group,
      arrows: app.ui.hideWraps ? [] : wrapArrows(snapshot),
      onMember: (m) => {
        app.ui.member = m === app.ui.member ? null : m;
        app.render();
      },
    }),
  );

  const changed = snapshot.nodes.filter((n) => n.changed);
  const sponsor = snapshot.nodes.find((n) => n.is_sponsor);
  root.append(
    h(
      "div",
      { class: "toolbar" },
      epochPicker(app),
      h("label", { class: "row" }, "Highlight",
        select(
          [["", "nobody"], ...memberOptions(app)],
          member ?? "",
          (v) => {
            app.ui.member = v === "" ? null : Number(v);
            app.render();
          },
        )),
      snapshot.wrap_edges.length
        ? checkbox(`Wrap edges (${snapshot.wrap_edges.length})`, !app.ui.hideWraps, (on) => {
          app.ui.hideWraps = !on;
          app.renderView();
        })
        : null,
      exportButtons(app, () => holder.querySelector("svg"), `tree-epoch${epoch}`),
    ),
    h(
      "p",
      { class: "caption" },
      h("strong", {}, `Epoch ${epoch}: ${snapshot.last_event}`),
      ` · ${entry.members.length} members · `,
      app.term("group key"),
      ` ${group.fp} (${keyName(group.ref)}) · ${changed.length} node(s) changed`,
      sponsor ? [" · ", app.term("sponsor"), ` ${who(sponsor.member)}`] : null,
      data.replayed ? [" ", badge("view rebuilt by replay", "", "a past view for one member comes from a disposable copy of the group")] : null,
    ),
    holder,
    legend(snapshot),
    snapshot.nodes.some((n) => n.bk_fp)
      ? h("p", { class: "hint" }, "Under each node: key fingerprint and version, then the ", app.term("blinded key"), " fingerprint. The ", app.term("co-path"), " is ringed when a member is highlighted.")
      : h("p", { class: "hint" }, "Under each node: key fingerprint and version."),
  );
}
