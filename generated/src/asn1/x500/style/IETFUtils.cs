namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1UniversalString = Org.BouncyCastle.Asn1.Asn1UniversalString;
using AttributeTypeAndValue = Org.BouncyCastle.Asn1.X500.AttributeTypeAndValue;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;
using IX500NameStyle = Org.BouncyCastle.Asn1.X500.IX500NameStyle;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X500NameBuilder = Org.BouncyCastle.Asn1.X500.X500NameBuilder;

public partial class IetfUtilities {
	internal static string Unescape(string elt) {
		if (elt.Length == 0) {
			return elt;
		}
		if (elt.IndexOfOrdinal('\\') < 0 && elt.IndexOfOrdinal('"') < 0) {
			return elt.TrimAscii();
		}
		bool escaped = false;
		bool quoted = false;
		StringBuilder buf = new StringBuilder(elt.Length);
		// Accumulator for a run of consecutive \HH escapes. Per RFC 4514 sec. 2.4
		// a \HH escape produces a single octet, and the resulting octet sequence
		// is the UTF-8 encoding of the character — so a run of pairs must be
		// decoded as UTF-8 (RFC 5280 sec. 4.1.2.4), not one Java char per pair.
		ByteArrayOutputStream hexBytes = new ByteArrayOutputStream();
		int[] lastEscapedHolder = new int[] { -1 };
		int start = 0;
		// if it's an escaped hash string and not an actual encoding in string form
		// we need to leave it escaped.
		if (elt[0] == '\\') {
			if (elt[1] == '#') {
				start = 2;
				buf.Append("\\#");
			}
		}
		bool nonWhiteSpaceEncountered = false;
		int hex1 = -1;
		for (int i = start; i != elt.Length; i++) {
			char c = elt[i];
			if (c != ' ') {
				nonWhiteSpaceEncountered = true;
			}
			if (c == '"') {
				if (!escaped) {
					quoted = !quoted;
				}
				else {
					CheckCompleteHexPair(hex1);
					FlushHexBytes(buf, hexBytes, lastEscapedHolder);
					buf.Append(c);
					escaped = false;
				}
			}
			else if (c == '\\' && !(escaped || quoted)) {
				escaped = true;
				// In case hexBytes is not empty, lastEscapedHolder will get updated when hexBytes is flushed
				lastEscapedHolder[0] = buf.Length();
			}
			else if (c == ' ' && !escaped && !nonWhiteSpaceEncountered) {
				// Skip leading spaces
			}
			else if (escaped && IsHexDigit(c)) {
				int hexDigit = ConvertHex(c);
				if (hex1 < 0) {
					hex1 = hexDigit;
				}
				else {
					hexBytes.Write(hex1 * 16 + hexDigit);
					escaped = false;
					hex1 = -1;
				}
			}
			else {
				// A '\' followed by a single hex digit and then a non-hex char is an
				// incomplete hexpair (RFC 4514 sec. 2.4 requires two), not a literal.
				CheckCompleteHexPair(hex1);
				FlushHexBytes(buf, hexBytes, lastEscapedHolder);
				buf.Append(c);
				escaped = false;
			}
		}
		// A '\' followed by a single hex digit at end of input is likewise incomplete.
		CheckCompleteHexPair(hex1);
		FlushHexBytes(buf, hexBytes, lastEscapedHolder);
		if (buf.Length() > 0) {
			while (buf.CharAt(buf.Length() - 1) == ' ' && lastEscapedHolder[0] < buf.Length() - 1) {
				buf.SetLength(buf.Length() - 1);
			}
		}
		return buf.ToString();
	}

	private static void FlushHexBytes(StringBuilder buf, ByteArrayOutputStream hexBytes, int[] lastEscapedHolder) {
		if (hexBytes.Size() == 0) {
			return;
		}
		string decoded = Strings.FromUtf8ByteArray(hexBytes.ToByteArray());
		hexBytes.Reset();
		buf.Append(decoded);
		lastEscapedHolder[0] = buf.Length() - 1;
	}

	private static void CheckCompleteHexPair(int hex1) {
		if (hex1 >= 0) {
			throw new System.ArgumentException("invalid hex escape in directory string");
		}
	}

	private static bool IsHexDigit(char c) {
		return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F');
	}

	private static int ConvertHex(char c) {
		if ('0' <= c && c <= '9') {
			return c - '0';
		}
		if ('a' <= c && c <= 'f') {
			return c - 'a' + 10;
		}
		return c - 'A' + 10;
	}

	public static Rdn[] RDNsFromString(string name, IX500NameStyle x500Style) {
		X500NameBuilder builder = new X500NameBuilder(x500Style);
		AddRDNs(builder, new X500NameTokenizer(name));
		return builder.BuildRDNs();
	}

	private static void AddRDNs(X500NameBuilder builder, X500NameTokenizer tokenizer) {
		string token;
		while ((token = tokenizer.NextToken()) != null) {
			if (token.IndexOfOrdinal('+') >= 0) {
				AddMultiValuedRDN(builder, new X500NameTokenizer(token, '+'));
			}
			else {
				AddRDN(builder, token);
			}
		}
	}

	private static void AddMultiValuedRDN(X500NameBuilder builder, X500NameTokenizer tokenizer) {
		string token = tokenizer.NextToken();
		if (token == null) {
			throw new System.ArgumentException("badly formatted directory string");
		}
		if (!tokenizer.HasMoreTokens()) {
			AddRDN(builder, token);
			return;
		}
		Vector<object> oids = new Vector<object>();
		Vector<object> values = new Vector<object>();
		IX500NameStyle style = builder.GetStyle();
		do {
			CollectAttributeTypeAndValue(style, oids, values, token);
			token = tokenizer.NextToken();
		} while (token != null);
		builder.AddMultiValuedRDN(ToOIDArray(oids), ToValueArray(values));
	}

	private static void AddRDN(X500NameBuilder builder, string token) {
		X500NameTokenizer tokenizer = new X500NameTokenizer(token, '=');
		string typeToken = tokenizer.NextToken();
		if (typeToken == null || !tokenizer.HasMoreTokens()) {
			throw new System.ArgumentException("badly formatted directory string");
		}
		string valueToken = CollectValueToken(tokenizer);
		DerObjectIdentifier oid = builder.GetStyle().AttrNameToOID(typeToken.TrimAscii());
		string value = Unescape(valueToken);
		builder.AddRDN(oid, value);
	}

	private static void CollectAttributeTypeAndValue(IX500NameStyle style, Vector<object> oids, Vector<object> values, string token) {
		X500NameTokenizer tokenizer = new X500NameTokenizer(token, '=');
		string typeToken = tokenizer.NextToken();
		if (typeToken == null || !tokenizer.HasMoreTokens()) {
			throw new System.ArgumentException("badly formatted directory string");
		}
		string valueToken = CollectValueToken(tokenizer);
		DerObjectIdentifier oid = style.AttrNameToOID(typeToken.TrimAscii());
		string value = Unescape(valueToken);
		oids.AddElement(oid);
		values.AddElement(value);
	}

	/*
	 * Consume the remaining input from an '='-separated tokenizer as the
	 * attributeValue. RFC 4514 sec. 3 allows unescaped '=' in stringchar, so
	 * only the FIRST '=' separates the attributeType from the attributeValue.
	 */
	private static string CollectValueToken(X500NameTokenizer tokenizer) {
		return tokenizer.Remaining();
	}

	private static string[] ToValueArray(Vector<object> values) {
		string[] tmp = new string[values.Size()];
		for (int i = 0; i != tmp.Length; i++) {
			tmp[i] = (string)values.ElementAt(i);
		}
		return tmp;
	}

	private static DerObjectIdentifier[] ToOIDArray(Vector<object> oids) {
		DerObjectIdentifier[] tmp = new DerObjectIdentifier[oids.Size()];
		for (int i = 0; i != tmp.Length; i++) {
			tmp[i] = (DerObjectIdentifier)oids.ElementAt(i);
		}
		return tmp;
	}

	public static string[] FindAttrNamesForOID(DerObjectIdentifier oid, Hashtable<object, object> lookup) {
		int count = 0;
		for (Enumeration<object> en = lookup.Elements(); en.HasMoreElements(); ) {
			if (oid.Equals(en.NextElement())) {
				count++;
			}
		}
		string[] aliases = new string[count];
		count = 0;
		for (Enumeration<object> en = lookup.Keys(); en.HasMoreElements(); ) {
			string key = (string)en.NextElement();
			if (oid.Equals(lookup.Get(key))) {
				aliases[count++] = key;
			}
		}
		return aliases;
	}

	public static DerObjectIdentifier DecodeAttrName(string name, Hashtable<object, object> lookUp) {
		if (name.RegionMatches(true, 0, "OID.", 0, 4)) {
			return new DerObjectIdentifier(name.Substring(4));
		}
		DerObjectIdentifier oid = DerObjectIdentifier.TryFromID(name);
		if (oid != null) {
			return oid;
		}
		oid = (DerObjectIdentifier)lookUp.Get(Strings.ToLowerCase(name));
		if (oid != null) {
			return oid;
		}
		throw new System.ArgumentException("Unknown object id - " + name + " - passed to distinguished name");
	}

	public static Asn1Encodable ValueFromHexString(string str, int off) {
		byte[] data = new byte[(str.Length - off) / 2];
		for (int index = 0; index != data.Length; index++) {
			char left = str[(index * 2) + off];
			char right = str[(index * 2) + off + 1];
			data[index] = (byte)((ConvertHex(left) << 4) | ConvertHex(right));
		}
		return Asn1Object.FromByteArray(data);
	}

	public static void AppendRDN(StringBuilder buf, Rdn rdn, Hashtable<object, object> oidSymbols) {
		if (rdn.IsMultiValued) {
			AttributeTypeAndValue[] atv = rdn.GetTypesAndValues();
			bool firstAtv = true;
			for (int j = 0; j != atv.Length; j++) {
				if (firstAtv) {
					firstAtv = false;
				}
				else {
					buf.Append('+');
				}
				AppendTypeAndValue(buf, atv[j], oidSymbols);
			}
		}
		else {
			AttributeTypeAndValue first = rdn.GetFirst();
			if (first != null) {
				AppendTypeAndValue(buf, first, oidSymbols);
			}
		}
	}

	public static void AppendRDN(StringBuffer buf, Rdn rdn, Hashtable<object, object> oidSymbols) {
		if (rdn.IsMultiValued) {
			AttributeTypeAndValue[] atv = rdn.GetTypesAndValues();
			bool firstAtv = true;
			for (int j = 0; j != atv.Length; j++) {
				if (firstAtv) {
					firstAtv = false;
				}
				else {
					buf.Append('+');
				}
				AppendTypeAndValue(buf, atv[j], oidSymbols);
			}
		}
		else {
			AttributeTypeAndValue first = rdn.GetFirst();
			if (first != null) {
				AppendTypeAndValue(buf, first, oidSymbols);
			}
		}
	}

	public static void AppendTypeAndValue(StringBuilder buf, AttributeTypeAndValue typeAndValue, Hashtable<object, object> oidSymbols) {
		string sym = (string)oidSymbols.Get(typeAndValue.Type);
		if (sym != null) {
			buf.Append(sym);
		}
		else {
			buf.Append(typeAndValue.Type.Id);
		}
		buf.Append('=');
		buf.Append(ValueToString(typeAndValue.Value));
	}

	public static void AppendTypeAndValue(StringBuffer buf, AttributeTypeAndValue typeAndValue, Hashtable<object, object> oidSymbols) {
		string sym = (string)oidSymbols.Get(typeAndValue.Type);
		if (sym != null) {
			buf.Append(sym);
		}
		else {
			buf.Append(typeAndValue.Type.Id);
		}
		buf.Append('=');
		buf.Append(ValueToString(typeAndValue.Value));
	}

	public static string ValueToString(Asn1Encodable value) {
		StringBuilder vBuf = new StringBuilder();
		if (value is IAsn1String && !(value is Asn1UniversalString)) {
			string v = ((IAsn1String)value).GetString();
			if (v.Length > 0 && v[0] == '#') {
				vBuf.Append('\\');
			}
			vBuf.Append(v);
		}
		else {
			try {
				vBuf.Append('#');
				// -DM Hex.toHexString
				vBuf.Append(Hex.ToHexString(value.ToAsn1Object().GetEncoded(IAsn1Encoding.DER)));
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("Other value has no encoded form");
			}
		}
		// Escape in a single linear pass into a fresh builder. The previous implementation escaped by
		// inserting a backslash into the buffer it was scanning (O(n) per insert), so a value of n
		// RFC 4514 special characters - or n leading/trailing spaces - cost ~n^2/2 character moves: a
		// CPU-exhaustion vector for an attacker-supplied large RDN reached via
		// X500Name.toString()/equals()/hashCode(). Output is unchanged.
		int len = vBuf.Length();
		// A leading "\#" (produced above when the value begins with '#') is emitted verbatim and the
		// leading-space escaping is suppressed, matching the original phase ordering.
		bool hashPrefix = len >= 2 && vBuf.CharAt(0) == '\\' && vBuf.CharAt(1) == '#';
		int firstNonSpace = 0;
		while (firstNonSpace < len && vBuf.CharAt(firstNonSpace) == ' ') {
			firstNonSpace++;
		}
		int lastNonSpace = len - 1;
		while (lastNonSpace >= 0 && vBuf.CharAt(lastNonSpace) == ' ') {
			lastNonSpace--;
		}
		StringBuilder @out = new StringBuilder(len + 16);
		int index = 0;
		if (hashPrefix) {
			@out.Append("\\#");
			index = 2;
		}
		for (; index < len; index++) {
			char c = vBuf.CharAt(index);
			bool escape;
			switch (c) {
			case ',':
			case '"':
			case '\\':
			case '+':
			case '=':
			case '<':
			case '>':
			case ';':
				escape = true;
				break;
			case ' ':
				// leading spaces escaped only without a "\#" prefix; trailing spaces always escaped.
				escape = (!hashPrefix && index < firstNonSpace) || index > lastNonSpace;
				break;
			default:
				escape = false;
				break;
			}
			if (escape) {
				@out.Append('\\');
			}
			@out.Append(c);
		}
		return @out.ToString();
	}

	public static string Canonicalize(string s) {
		if (s.Length > 0 && s[0] == '#') {
			Asn1Object obj = DecodeObject(s);
			if (obj is IAsn1String) {
				s = ((IAsn1String)obj).GetString();
			}
		}
		s = Strings.ToLowerCase(s);
		int length = s.Length;
		if (length < 2) {
			return s;
		}
		int start = 0;
		int last = length - 1;
		while (start < last && s[start] == '\\' && s[start + 1] == ' ') {
			start += 2;
		}
		int end = last;
		int first = start + 1;
		while (end > first && s[end - 1] == '\\' && s[end] == ' ') {
			end -= 2;
		}
		if (start > 0 || end < last) {
			s = s.SubstringTo(start, end + 1);
		}
		return StripInternalSpaces(s);
	}

	public static string CanonicalString(Asn1Encodable value) {
		return Canonicalize(ValueToString(value));
	}

	private static Asn1Object DecodeObject(string oValue) {
		try {
			return Asn1Object.FromByteArray(Hex.DecodeStrict(oValue, 1, oValue.Length - 1));
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("unknown encoding in name", e);
		}
	}

	public static string StripInternalSpaces(string str) {
		if (str.IndexOfOrdinal("  ") < 0) {
			return str;
		}
		StringBuilder res = new StringBuilder();
		char c1 = str[0];
		res.Append(c1);
		for (int k = 1; k < str.Length; k++) {
			char c2 = str[k];
			if (!(c1 == ' ' && c2 == ' ')) {
				res.Append(c2);
				c1 = c2;
			}
		}
		return res.ToString();
	}

	public static bool RdnAreEqual(Rdn rdn1, Rdn rdn2) {
		if (rdn1.Count != rdn2.Count) {
			return false;
		}
		AttributeTypeAndValue[] atvs1 = rdn1.GetTypesAndValues();
		AttributeTypeAndValue[] atvs2 = rdn2.GetTypesAndValues();
		if (atvs1.Length != atvs2.Length) {
			return false;
		}
		for (int i = 0; i != atvs1.Length; i++) {
			if (!AtvAreEqual(atvs1[i], atvs2[i])) {
				return false;
			}
		}
		return true;
	}

	private static bool AtvAreEqual(AttributeTypeAndValue atv1, AttributeTypeAndValue atv2) {
		if (atv1 == atv2) {
			return true;
		}
		if (null == atv1 || null == atv2) {
			return false;
		}
		DerObjectIdentifier o1 = atv1.Type;
		DerObjectIdentifier o2 = atv2.Type;
		if (!o1.Equals(o2)) {
			return false;
		}
		string v1 = CanonicalString(atv1.Value);
		string v2 = CanonicalString(atv2.Value);
		if (!v1.Equals(v2)) {
			return false;
		}
		return true;
	}
}
