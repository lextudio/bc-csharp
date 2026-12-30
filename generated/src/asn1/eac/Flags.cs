namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;

public partial class Flags {
	internal int value = 0;

	public Flags() {
	}

	public Flags(int v) {
		value = v;
	}

	public virtual void Set(int flag) {
		value |= flag;
	}

	public virtual bool IsSet(int flag) {
		return (value & flag) != 0;
	}

	public virtual int GetFlags() {
		return value;
	}

	/* Java 1.5
	String decode(Map<Integer, String> decodeMap)
	{
	StringJoiner joiner = new StringJoiner(" ");
	for (int i : decodeMap.keySet())
	{
	if (isSet(i))
	joiner.add(decodeMap.get(i));
	}
	return joiner.toString();
	}
	 */
	internal virtual string Decode(Hashtable<object, object> decodeMap) {
		Flags.StringJoiner joiner = new Flags.StringJoiner(" ");
		Enumeration<object> e = decodeMap.Keys();
		while (e.HasMoreElements()) {
			int? i = (int?)e.NextElement();
			if (IsSet(i.IntValue())) {
				joiner.Add((string)decodeMap.Get(i));
			}
		}
		return joiner.ToString();
	}

	internal partial class StringJoiner {
		internal string mSeparator;

		internal bool First = true;

		internal StringBuilder b = new StringBuilder();

		public StringJoiner(string separator) {
			mSeparator = separator;
		}

		public virtual void Add(string str) {
			if (First) {
				First = false;
			}
			else {
				b.Append(mSeparator);
			}
			b.Append(str);
		}

		public override string ToString() {
			return b.ToString();
		}
	}
}
