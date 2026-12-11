"use client";

import { useRouter } from "next/navigation";
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";

import { filterCommands, navigationAllowed } from "../lib/navigation";
import { Icon } from "./icons";

// Click outside closes it where `closedby` is unsupported (Safari); Esc works everywhere.
function outside(event: PointerEvent, dialog: HTMLDialogElement): boolean {
  const box = dialog.getBoundingClientRect();
  return event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
}

export function CommandPalette({ dialogRef, administrator = false }: { dialogRef: React.RefObject<HTMLDialogElement | null>; administrator?: boolean }) {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const listId = useId();
  const titleId = useId();
  const results = useMemo(() => filterCommands(query).filter(item => navigationAllowed(item, administrator)), [query, administrator]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const reset = () => {
      setQuery("");
      setActive(0);
      if (listRef.current) listRef.current.scrollTop = 0;
    };
    dialog.addEventListener("close", reset);
    if ("closedBy" in HTMLDialogElement.prototype) return () => dialog.removeEventListener("close", reset);
    let pressedOutside = false;
    const down = (event: PointerEvent) => { pressedOutside = outside(event, dialog); };
    const up = (event: PointerEvent) => { if (pressedOutside && outside(event, dialog)) dialog.close(); };
    dialog.addEventListener("pointerdown", down);
    dialog.addEventListener("pointerup", up);
    return () => {
      dialog.removeEventListener("close", reset);
      dialog.removeEventListener("pointerdown", down);
      dialog.removeEventListener("pointerup", up);
    };
  }, [dialogRef]);

  function choose(index: number) {
    const command = results[index];
    if (!command) return;
    dialogRef.current?.close();
    router.push(command.href);
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!results.length) return;
      const step = event.key === "ArrowDown" ? 1 : -1;
      const next = Math.max(0, Math.min(active + step, results.length - 1));
      setActive(next);
      listRef.current?.querySelectorAll('[role="option"]')[next]?.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
    else if (event.key === "Enter") { event.preventDefault(); choose(active); }
  }

  let lastGroup: string | null = null;
  return (
    <dialog ref={dialogRef} className="command-palette" aria-labelledby={titleId} closedby="any">
      <h2 id={titleId} className="visually-hidden">Go to</h2>
      <div className="command-palette__search">
        <Icon name="search" />
        <input
          ref={inputRef}
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-activedescendant={results[active] ? `${listId}-${active}` : undefined}
          aria-label="Search pages and actions"
          placeholder="Search pages and actions…"
          value={query}
          onChange={(event) => {
            setQuery(event.currentTarget.value);
            setActive(0);
            if (listRef.current) listRef.current.scrollTop = 0;
          }}
          onKeyDown={onKeyDown}
        />
        <kbd>Esc</kbd>
      </div>
      <ul ref={listRef} className="command-palette__results" id={listId} role="listbox" aria-label="Results">
        {results.length === 0 && <li className="command-palette__empty" role="presentation">No page or action matches “{query}”.</li>}
        {results.map((command, index) => {
          const heading = command.group !== lastGroup ? command.group : null;
          lastGroup = command.group;
          return (
            <li key={command.id} role="presentation">
              {heading && <span className="command-palette__group" aria-hidden="true">{heading}</span>}
              <div
                id={`${listId}-${index}`}
                role="option"
                aria-selected={index === active}
                className="command-palette__option"
                onPointerMove={() => setActive(index)}
                onClick={() => choose(index)}
              >
                <strong>{command.label}</strong>
                <span>{command.hint}</span>
              </div>
            </li>
          );
        })}
      </ul>
      <p className="command-palette__footer"><kbd>↑</kbd><kbd>↓</kbd> move · <kbd>Enter</kbd> open · <kbd>Ctrl</kbd>+<kbd>K</kbd> anywhere</p>
    </dialog>
  );
}
