import type { EntityType, GraphNode } from "./types";

const COLUMN_BY_TYPE: Record<EntityType, number> = {
  EntryPoint: 0,
  Agent: 1,
  Tool: 2,
  Identity: 3,
  CrownJewel: 4,
};

/**
 * Deterministic left-to-right tiered security layout so attack paths flow
 * naturally from EntryPoint -> Agent -> Tool -> Identity -> CrownJewel/Sink.
 */
export function computeLayeredPositions(
  nodes: GraphNode[]
): Record<string, { x: number; y: number }> {
  const columns: Record<number, GraphNode[]> = { 0: [], 1: [], 2: [], 3: [], 4: [] };

  for (const node of nodes) {
    const col = COLUMN_BY_TYPE[node.type] ?? 2;
    columns[col].push(node);
  }

  // Spread multi-agent chains slightly horizontally if >1 Agent exists
  const positions: Record<string, { x: number; y: number }> = {};
  const colSpacing = 290;
  const rowSpacing = 145;

  for (const [colIdxStr, colNodes] of Object.entries(columns)) {
    const colIdx = Number(colIdxStr);
    const totalHeight = (colNodes.length - 1) * rowSpacing;
    const startY = Math.max(40, 260 - totalHeight / 2);

    colNodes.forEach((node, rowIdx) => {
      const staggerX = colIdx === 1 && rowIdx > 0 ? 55 * (rowIdx % 2) : 0;
      positions[node.id] = {
        x: 60 + colIdx * colSpacing + staggerX,
        y: startY + rowIdx * rowSpacing,
      };
    });
  }

  return positions;
}
