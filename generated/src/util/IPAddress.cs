namespace Org.BouncyCastle.Utilities.Net;

using Org.BouncyCastle.Sharpen;

/// <summary>Utility methods for processing String objects containing IP addresses.</summary>
public partial class IPAddress {
	/// <summary>Validate the given IPv4 or IPv6 address.</summary>
	/// <param name="address">the IP address as a String.</param>
	/// <returns>true if a valid address, false otherwise</returns>
	public static bool IsValid(string address) {
		return IsValidIPv4(address) || IsValidIPv6(address);
	}

	/// <summary>Validate the given IPv4 or IPv6 address and netmask.</summary>
	/// <param name="address">the IP address as a String.</param>
	/// <returns>true if a valid address with netmask, false otherwise</returns>
	public static bool IsValidWithNetMask(string address) {
		return IsValidIPv4WithNetmask(address) || IsValidIPv6WithNetmask(address);
	}

	/// <summary>Validate the given IPv4 address.</summary>
	/// <param name="address">the IP address as a String.</param>
	/// <returns>true if a valid IPv4 address, false otherwise</returns>
	public static bool IsValidIPv4(string address) {
		int length = address.Length;
		if (length < 7 || length > 15) {
			return false;
		}
		int pos = 0;
		for (int octetIndex = 0; octetIndex < 3; ++octetIndex) {
			int end = address.IndexOfOrdinal('.', pos);
			if (!IsParseableIPv4Octet(address, pos, end)) {
				return false;
			}
			pos = end + 1;
		}
		return IsParseableIPv4Octet(address, pos, length);
	}

	public static bool IsValidIPv4WithNetmask(string address) {
		int index = address.IndexOfOrdinal("/");
		if (index < 1) {
			return false;
		}
		string before = address.SubstringTo(0, index);
		string after = address.Substring(index + 1);
		return IsValidIPv4(before) && (IsValidIPv4(after) || IsParseableIPv4Mask(after));
	}

	/// <summary>Validate the given IPv6 address.</summary>
	/// <param name="address">the IP address as a String.</param>
	/// <returns>true if a valid IPv6 address, false otherwise</returns>
	public static bool IsValidIPv6(string address) {
		if (address.Length == 0) {
			return false;
		}
		char firstChar = address[0];
		if (firstChar != ':' && Character.Digit(firstChar, 16) < 0) {
			return false;
		}
		int segmentCount = 0;
		string temp = address + ":";
		bool doubleColonFound = false;
		int pos = 0;
		int end;
		while (pos < temp.Length && (end = temp.IndexOfOrdinal(':', pos)) >= pos) {
			if (segmentCount == 8) {
				return false;
			}
			if (pos != end) {
				string value = temp.SubstringTo(pos, end);
				if (end == temp.Length - 1 && value.IndexOfOrdinal('.') > 0) {
					// add an extra one as address covers 2 words.
					if (++segmentCount == 8) {
						return false;
					}
					if (!IsValidIPv4(value)) {
						return false;
					}
				}
				else if (!IsParseableIPv6Segment(temp, pos, end)) {
					return false;
				}
			}
			else {
				if (end != 1 && end != temp.Length - 1 && doubleColonFound) {
					return false;
				}
				doubleColonFound = true;
			}
			pos = end + 1;
			++segmentCount;
		}
		return segmentCount == 8 || doubleColonFound;
	}

	public static bool IsValidIPv6WithNetmask(string address) {
		int index = address.IndexOfOrdinal("/");
		if (index < 1) {
			return false;
		}
		string before = address.SubstringTo(0, index);
		string after = address.Substring(index + 1);
		return IsValidIPv6(before) && (IsValidIPv6(after) || IsParseableIPv6Mask(after));
	}

	private static bool IsParseableIPv4Mask(string s) {
		return IsParseable(s, 0, s.Length, 10, 2, false, 0, 32);
	}

	private static bool IsParseableIPv4Octet(string s, int pos, int end) {
		return IsParseable(s, pos, end, 10, 3, true, 0, 255);
	}

	private static bool IsParseableIPv6Mask(string s) {
		return IsParseable(s, 0, s.Length, 10, 3, false, 1, 128);
	}

	private static bool IsParseableIPv6Segment(string s, int pos, int end) {
		return IsParseable(s, pos, end, 16, 4, true, 0x0000, 0xFFFF);
	}

	private static bool IsParseable(string s, int pos, int end, int radix, int maxLength, bool allowLeadingZero, int minValue, int maxValue) {
		int length = end - pos;
		if (length < 1 | length > maxLength) {
			return false;
		}
		bool checkLeadingZero = length > 1 & !allowLeadingZero;
		if (checkLeadingZero && Character.Digit(s[pos], radix) <= 0) {
			return false;
		}
		int value = 0;
		while (pos < end) {
			char c = s[pos++];
			int d = Character.Digit(c, radix);
			if (d < 0) {
				return false;
			}
			value *= radix;
			value += d;
		}
		return value >= minValue & value <= maxValue;
	}
}
