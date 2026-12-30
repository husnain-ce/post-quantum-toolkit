// SPDX-License-Identifier: Apache-2.0 OR MIT

const PURPOSE_NAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;

export function isPurposeName(name: unknown): name is string {
  return typeof name === "string" && PURPOSE_NAME.test(name);
}

export function isVersionOrTime(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}
