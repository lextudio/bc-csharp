namespace Org.BouncyCastle.Asn1.X500.Style;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// class for breaking up an X500 Name into it's component tokens, ala
/// java.util.StringTokenizer. We need this class as some of the
/// lightweight Java environment don't support classes like
/// StringTokenizer.
/// </summary>
public partial class X500NameTokenizer {
	private readonly string value;

	private readonly char separator;

	private int index;

	public X500NameTokenizer(string oid) : this(oid, ',') {
	}

	public X500NameTokenizer(string oid, char separator) {
		if (oid == null) {
			throw new System.ArgumentNullException();
		}
		if (separator == '"' || separator == '\\') {
			throw new System.ArgumentException("reserved separator character");
		}
		this.value = oid;
		this.separator = separator;
		this.index = oid.Length < 1 ? 0 : -1;
	}

	public virtual bool HasMoreTokens() {
		return index < value.Length;
	}

	public virtual string NextToken() {
		int length = value.Length;
		if (index >= length) {
			return null;
		}
		bool quoted = false;
		bool escaped = false;
		int beginIndex = index + 1;
		while (++index < length) {
			char c = value[index];
			if (escaped) {
				escaped = false;
			}
			else if (c == '"') {
				quoted = !quoted;
			}
			else if (quoted) {
			}
			else if (c == '\\') {
				escaped = true;
			}
			else if (c == separator) {
				return value.SubstringTo(beginIndex, index);
			}
		}
		if (escaped || quoted) {
			throw new System.ArgumentException("badly formatted directory string");
		}
		return value.SubstringTo(beginIndex, index);
	}

	public virtual string Remaining() {
		int length = value.Length;
		if (index >= length) {
			return null;
		}
		int beginIndex = index + 1;
		index = length;
		return value.SubstringTo(beginIndex, length);
	}
}
