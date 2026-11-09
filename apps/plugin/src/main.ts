import { Plugin } from 'obsidian';

export default class SelectiveSyncPlugin extends Plugin {
  onload(): void {
    console.log('[selective-sync] loaded');
  }

  onunload(): void {
    console.log('[selective-sync] unloaded');
  }
}
