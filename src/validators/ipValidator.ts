import type { IpVersion } from '../types/pii.js';

export interface IpValidationResult {
  isValid: boolean;
  version?: IpVersion;
  normalized: string;
  reason: string;
}

const IPV4_OCTET_REGEX = /^(?:0|[1-9]\d{0,2})$/;
const IPV6_HEX_GROUP_REGEX = /^[0-9a-fA-F]{1,4}$/;

/**
 * Validates a dotted-quad IPv4 address (each octet 0–255, no leading zeros unless "0").
 */
export function validateIPv4(rawValue: string): IpValidationResult {
  const parts = rawValue.split('.');
  if (parts.length !== 4) {
    return {
      isValid: false,
      normalized: rawValue,
      reason: 'IPv4 address must contain exactly 4 dot-separated octets.',
    };
  }

  const octets: number[] = [];
  for (const part of parts) {
    if (!IPV4_OCTET_REGEX.test(part)) {
      return {
        isValid: false,
        normalized: rawValue,
        reason: `Invalid IPv4 octet "${part}".`,
      };
    }
    const num = Number(part);
    if (num < 0 || num > 255) {
      return {
        isValid: false,
        normalized: rawValue,
        reason: `IPv4 octet ${num} is outside 0–255.`,
      };
    }
    octets.push(num);
  }

  return {
    isValid: true,
    version: 'IPv4',
    normalized: octets.join('.'),
    reason: 'Valid IPv4 dotted-quad address (octets within 0–255).',
  };
}

/**
 * Expands a validated IPv6 address into 8 lowercase 4-hex-digit groups for canonical normalization.
 */
function expandIPv6Groups(left: string[], right: string[], ipv4TailBytes?: [number, number]): string {
  const tailGroups = ipv4TailBytes
    ? [
        ipv4TailBytes[0].toString(16).padStart(4, '0'),
        ipv4TailBytes[1].toString(16).padStart(4, '0'),
      ]
    : [];

  const totalPresent = left.length + right.length + tailGroups.length;
  const zeroFillCount = 8 - totalPresent;
  const expanded = [
    ...left.map((g) => g.toLowerCase().padStart(4, '0')),
    ...Array<string>(zeroFillCount).fill('0000'),
    ...right.map((g) => g.toLowerCase().padStart(4, '0')),
    ...tailGroups,
  ];
  return expanded.join(':');
}

/**
 * Validates an IPv6 address including full, :: compressed, and IPv4-mapped forms.
 */
export function validateIPv6(rawValue: string): IpValidationResult {
  if (!rawValue.includes(':') || rawValue.includes(':::')) {
    return {
      isValid: false,
      normalized: rawValue,
      reason: 'Invalid IPv6 colon syntax.',
    };
  }

  const compressionParts = rawValue.split('::');
  if (compressionParts.length > 2) {
    return {
      isValid: false,
      normalized: rawValue,
      reason: 'IPv6 address can contain at most one "::" compression marker.',
    };
  }

  const hasCompression = compressionParts.length === 2;
  const leftRaw = compressionParts[0] ?? '';
  const rightRaw = hasCompression ? (compressionParts[1] ?? '') : '';

  const leftGroups = leftRaw === '' ? [] : leftRaw.split(':');
  const rightGroups = rightRaw === '' ? [] : rightRaw.split(':');

  // Detect optional IPv4 tail in the rightmost group
  let ipv4TailBytes: [number, number] | undefined;
  const tailTarget = hasCompression ? rightGroups : leftGroups;
  const lastGroup = tailTarget[tailTarget.length - 1];
  if (lastGroup !== undefined && lastGroup.includes('.')) {
    const ipv4Check = validateIPv4(lastGroup);
    if (!ipv4Check.isValid) {
      return {
        isValid: false,
        normalized: rawValue,
        reason: `Invalid embedded IPv4 suffix in IPv6 address: ${ipv4Check.reason}`,
      };
    }
    const octets = ipv4Check.normalized.split('.').map(Number);
    ipv4TailBytes = [
      ((octets[0]! << 8) | octets[1]!) >>> 0,
      ((octets[2]! << 8) | octets[3]!) >>> 0,
    ];
    tailTarget.pop();
  }

  for (const group of leftGroups) {
    if (!IPV6_HEX_GROUP_REGEX.test(group)) {
      return {
        isValid: false,
        normalized: rawValue,
        reason: `Invalid IPv6 hextet "${group}".`,
      };
    }
  }
  for (const group of rightGroups) {
    if (!IPV6_HEX_GROUP_REGEX.test(group)) {
      return {
        isValid: false,
        normalized: rawValue,
        reason: `Invalid IPv6 hextet "${group}".`,
      };
    }
  }

  const groupCount = leftGroups.length + rightGroups.length + (ipv4TailBytes ? 2 : 0);

  if (hasCompression) {
    // "::" must compress at least one 16-bit group (so explicit groups < 8)
    if (groupCount >= 8) {
      return {
        isValid: false,
        normalized: rawValue,
        reason: 'IPv6 address with "::" has too many explicit groups.',
      };
    }
  } else if (groupCount !== 8) {
    return {
      isValid: false,
      normalized: rawValue,
      reason: `Uncompressed IPv6 address must have 8 hextets; found ${groupCount}.`,
    };
  }

  return {
    isValid: true,
    version: 'IPv6',
    normalized: expandIPv6Groups(leftGroups, rightGroups, ipv4TailBytes),
    reason: 'Valid IPv6 syntax.',
  };
}

/**
 * Validates either an IPv4 or IPv6 address.
 */
export function validateIpAddress(rawValue: string): IpValidationResult {
  if (rawValue.includes(':')) {
    return validateIPv6(rawValue);
  }
  return validateIPv4(rawValue);
}
