// Places the nodes of a Snapshot for drawing. No DOM, no tree rules: it reads the
// parent and children ids the core sent, and collapses subtrees that do not fit.

export const DX = 78; // horizontal space of one visible leaf
export const DY = 96; // vertical space of one level

export function index(snapshot) {
  return new Map(snapshot.nodes.map((node) => [node.id, node]));
}

// The ids from a node up to the root.
export function pathUp(byId, id) {
  const path = [];
  for (let at = byId.get(id); at; at = byId.get(at.parent)) path.push(at.id);
  return path;
}

export function leafOf(snapshot, member) {
  return snapshot.nodes.find((node) => node.member === member);
}

// Which nodes to open. focus: ids that must stay visible. toggled: id -> true (open)
// or false (closed), set by the user. budget: visible leaves to aim for.
function expansion(snapshot, byId, { focus, toggled, budget }) {
  const wanted = new Set();
  for (const id of focus) for (const up of pathUp(byId, id)) wanted.add(up);
  const shown = new Map(); // opened node id -> the children to show
  const queues = [[], []]; // focus paths first, then everything else, level by level
  const push = (id) => queues[wanted.has(id) ? 0 : 1].push(id);
  push(snapshot.root);
  let visible = 1;
  let next = [0, 0];
  for (;;) {
    const which = next[0] < queues[0].length ? 0 : 1;
    if (next[which] >= queues[which].length) break;
    const node = byId.get(queues[which][next[which]++]);
    if (!node.children.length) continue;
    const choice = toggled.get(node.id);
    if (choice === false) continue;
    let children = node.children;
    const wide = children.length > budget; // a star, or a very wide node
    if (wide && choice !== true) {
      const kept = new Set(children.filter((id) => wanted.has(id)));
      for (const id of children) if (kept.size < budget - 1) kept.add(id);
      children = children.filter((id) => kept.has(id));
    } else if (
      choice !== true &&
      !wanted.has(node.id) &&
      visible + children.length - 1 > budget
    ) {
      continue;
    }
    shown.set(node.id, children);
    visible += children.length - 1;
    children.forEach(push);
  }
  return shown;
}

export function layout(snapshot, options = {}) {
  const {
    focus = [],
    toggled = new Map(),
    budget = 48,
    dx = DX,
    dy = DY,
  } = options;
  const byId = index(snapshot);
  const shown = expansion(snapshot, byId, { focus, toggled, budget });
  const items = [];
  const edges = [];
  const where = new Map(); // node id -> key of the item that stands for it
  let column = 0;
  let depthMax = 0;

  const hide = (id, key) => {
    const stack = [id];
    while (stack.length) {
      const node = byId.get(stack.pop());
      where.set(node.id, key);
      stack.push(...node.children);
    }
  };

  const place = (id, depth) => {
    const node = byId.get(id);
    const key = `n${id}`;
    depthMax = Math.max(depthMax, depth);
    const item = { key, node, y: depth * dy, x: 0, type: "node", count: node.size };
    where.set(id, key);
    const children = shown.get(id);
    if (!children) {
      if (node.children.length) {
        item.type = "collapsed";
        for (const child of node.children) hide(child, key);
      } else {
        item.type = "leaf";
      }
      item.x = column++ * dx;
      items.push(item);
      return item;
    }
    const placed = children.map((child) => place(child, depth + 1));
    const hidden = node.children.filter((child) => !children.includes(child));
    if (hidden.length) {
      const more = {
        key: `more${id}`,
        type: "more",
        parent: id,
        count: hidden.reduce((sum, child) => sum + byId.get(child).size, 0),
        x: column++ * dx,
        y: (depth + 1) * dy,
      };
      depthMax = Math.max(depthMax, depth + 1);
      for (const child of hidden) hide(child, more.key);
      items.push(more);
      placed.push(more);
    }
    item.x = (placed[0].x + placed[placed.length - 1].x) / 2;
    items.push(item);
    for (const child of placed) {
      edges.push({ from: item, to: child });
    }
    return item;
  };

  place(snapshot.root, 0);
  return {
    items,
    edges,
    where,
    width: Math.max(column - 1, 0) * dx,
    height: depthMax * dy,
  };
}
