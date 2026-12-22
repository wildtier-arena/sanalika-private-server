'use strict';
/**
 * Street data for the Sanalika Node server.
 *
 * The street files come from the client's own data (cadde01_tr.xml and friends,
 * converted to JSON by tools/xml2json.py). Each one carries the walk grid, the
 * props ("boxes") and the NPCs ("bots").
 *
 * Grid: `rows` strings of `cols` characters, '1' = blocked, '0' = walkable,
 * indexed [row][col] where row is y and col is x. World space is
 * `width` x `height` pixels, so a cell is width/cols by height/rows.
 */

const fs = require('fs');
const path = require('path');

// Street files ship inside this folder so the server runs from a bare copy.
// The build tree keeps the originals in server-package/data/streets.
const CANDIDATE_DIRS = [
  path.join(__dirname, 'data', 'streets'),
  path.join(__dirname, '..', 'server-package', 'data', 'streets'),
];
const DEFAULT_DIR = CANDIDATE_DIRS.find((d) => fs.existsSync(d)) || CANDIDATE_DIRS[0];

// Some street files carry no <res width height> element (cadde06 does not), so
// there is no pixel size to read. Fall back to the cell size cadde01 implies
// (800/55 by 550/60) rather than leaving the grid unscaled.
const DEFAULT_CELL = { w: 800 / 55, h: 550 / 60 };

class Street {
  constructor(raw) {
    this.id = raw.id;
    this.name = raw.name;
    this.media = raw.media;
    this.cols = raw.cols || (raw.grid[0] || '').length;
    this.rows = raw.rows || raw.grid.length;
    this.width = raw.width || Math.round(this.cols * DEFAULT_CELL.w);
    this.height = raw.height || Math.round(this.rows * DEFAULT_CELL.h);
    this.sizeSource = raw.width && raw.height ? 'street file' : 'derived from the default cell size';
    this.grid = raw.grid;
    this.boxes = raw.boxes || [];
    this.bots = (raw.bots || []).map((b, i) => ({
      id: b.id === undefined ? i : b.id,
      nick: b.nick,
      def: b.def,
      bit: b.bit || 0,
    }));
    this.cellW = this.width / this.cols;
    this.cellH = this.height / this.rows;
  }

  cell(col, row) {
    if (!Number.isFinite(col) || !Number.isFinite(row)) return '1';
    col = Math.floor(col);
    row = Math.floor(row);
    if (row < 0 || row >= this.rows || col < 0 || col >= this.cols) return '1';
    const line = this.grid[row];
    if (typeof line !== 'string') return '1';
    return line[col] || '1';
  }

  /** col/row space */
  walkableCell(col, row) {
    return this.cell(col, row) === '0';
  }

  /** pixel space, the way the client reports positions */
  walkable(x, y) {
    return this.walkableCell(Math.floor(x / this.cellW), Math.floor(y / this.cellH));
  }

  /** nearest walkable cell to a point, searched in rings; null if the street is full */
  nearestWalkable(x, y) {
    const startCol = Math.floor(x / this.cellW);
    const startRow = Math.floor(y / this.cellH);
    if (this.walkableCell(startCol, startRow)) return { col: startCol, row: startRow };
    for (let r = 1; r < Math.max(this.cols, this.rows); r++) {
      for (let dr = -r; dr <= r; dr++) {
        for (let dc = -r; dc <= r; dc++) {
          if (Math.max(Math.abs(dr), Math.abs(dc)) !== r) continue;
          if (this.walkableCell(startCol + dc, startRow + dr)) {
            return { col: startCol + dc, row: startRow + dr };
          }
        }
      }
    }
    return null;
  }

  /** a default spawn: the middle of the street, nudged to the nearest free cell */
  spawn() {
    const cell = this.nearestWalkable(this.width / 2, this.height / 2);
    if (!cell) return { x: this.width / 2, y: this.height / 2 };
    return {
      x: Math.round((cell.col + 0.5) * this.cellW),
      y: Math.round((cell.row + 0.5) * this.cellH),
    };
  }

  summary() {
    return {
      id: this.id,
      name: this.name,
      width: this.width,
      height: this.height,
      cols: this.cols,
      rows: this.rows,
      bots: this.bots.length,
    };
  }
}

class StreetSet {
  constructor(dir = DEFAULT_DIR) {
    this.dir = dir;
    this.byId = new Map();
    this.load();
  }

  load() {
    if (!fs.existsSync(this.dir)) return;
    for (const file of fs.readdirSync(this.dir)) {
      if (!file.endsWith('.json')) continue;
      const raw = JSON.parse(fs.readFileSync(path.join(this.dir, file), 'utf8'));
      const street = new Street(raw);
      this.byId.set(street.id, street);
    }
  }

  list() {
    return [...this.byId.values()].map((s) => s.summary());
  }

  get(id) {
    return this.byId.get(id) || null;
  }

  /** the client may name a street by id ("cadde01") or display name ("1. Cadde") */
  find(name) {
    if (!name) return null;
    if (this.byId.has(name)) return this.byId.get(name);
    const lower = String(name).toLowerCase();
    for (const street of this.byId.values()) {
      if (street.name.toLowerCase() === lower) return street;
    }
    return null;
  }
}

module.exports = { Street, StreetSet };
