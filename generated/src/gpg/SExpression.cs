namespace Org.BouncyCastle.Gpg;

using Org.BouncyCastle.Sharpen;
using Characters = Org.BouncyCastle.Utilities.Characters;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using PgpExtendedKeyAttribute = Org.BouncyCastle.Bcpg.OpenPgp.PgpExtendedKeyAttribute;
using PgpRuntimeOperationException = Org.BouncyCastle.Bcpg.OpenPgp.PgpRuntimeOperationException;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using Strings = Org.BouncyCastle.Utilities.Strings;

public partial class SExpression {
	internal sealed class HashSet_1 : HashSet<char?> {
		internal HashSet_1() {
			Init_();
		}

		private void Init_() {
			{
				Add(Characters.ValueOf(' '));
				Add(Characters.ValueOf(')'));
				Add(Characters.ValueOf('('));
				Add(Characters.ValueOf('#'));
				Add(Characters.ValueOf('"'));
				Add(Characters.ValueOf(':'));
			}
		}
	}

	//TODO  make immutable.
	private static readonly Set<char?> labelStop = new HashSet_1();

	internal sealed class HashSet_2 : HashSet<string> {
		internal HashSet_2() {
			Init_();
		}

		private void Init_() {
			{
				Add("protected");
				Add("protected-at");
				Add("curve");
			}
		}
	}

	private static readonly Set<string> stringLabels = new HashSet_2();

	private readonly ArrayList<object> values = new ArrayList<object>();

	private bool canonical = false;

	private bool parseCanonical = false;

	public SExpression(List<object> values) {
		this.values.AddAll(values);
	}

	public SExpression() {
	}

	public static SExpression Parse(byte[] src, int maxDepth) {
		return Parse(new ByteArrayInputStream(src), maxDepth);
	}

	/// <summary>Parser for canonical and normal S-Expressions</summary>
	/// <param name="_src">Input</param>
	/// <param name="maxDepth">maximum recursion depth before failing</param>
	/// <returns>An SExpression</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static SExpression Parse(InputStream _src, int maxDepth) {
		return ParseExpression(new PushbackInputStream(_src, 2), null, new ByteArrayOutputStream(), maxDepth);
	}

	private static SExpression ParseExpression(PushbackInputStream src, SExpression expr, ByteArrayOutputStream accumulator, int maxDepth) {
		if (accumulator == null) {
			accumulator = new ByteArrayOutputStream();
		}
		try {
			//
			// While we are using the callstack we want to artificially limit depth so
			// a malformed message cannot cause a denial service via the callstack.
			//
			maxDepth--;
			if (maxDepth < 0) {
				throw new System.InvalidOperationException("S-Expression exceeded maximum depth");
			}
			int c;
			for (; ; ) {
				// eg (d\n #ABAB#)
				c = ConsumeUntilSkipCRorLF(src, accumulator, labelStop);
				if (c == ':') {
					if (expr == null) {
						throw new System.IO.IOException("invalid input stream at ':'");
					}
					try {
						int len = Integer.ParseInt(Strings.FromByteArray(accumulator.ToByteArray()));
						if (len < 0) {
							throw new System.IO.IOException("invalid negative length in S-Expression");
						}
						// Read the declared length incrementally rather than pre-allocating
						// new byte[len]: a hostile length (up to Integer.MAX_VALUE) would otherwise
						// drive a large allocation from a few input bytes. See github #2338.
						byte[] b = Streams.ReadLenBytesFully(src, len);
						if (expr.parseCanonical) {
							int size = expr.values.Size();
							if (size > 0) {
								object @object = expr.values.Get(size - 1);
								if (@object is string && stringLabels.Contains(@object)) {
									expr.AddValue(Strings.FromUtf8ByteArray(b));
								}
								else {
									expr.AddValue(b);
								}
							}
							else {
								expr.AddValue(Strings.FromUtf8ByteArray(b));
							}
						}
						else {
							expr.AddValue(b);
							expr.SetCanonical(true);
						}
					}
					catch (NumberFormatException e) {
						expr.AddValue(accumulator.ToByteArray());
					}
					continue;
				}
				if (accumulator.Size() > 0) {
					if (expr == null) {
						throw new System.IO.IOException("invalid input stream");
					}
					expr.AddValue(Strings.FromByteArray(accumulator.ToByteArray()));
				}
				if (c == '(') {
					if (expr == null) {
						expr = new SExpression();
						ParseExpression(src, expr, accumulator, maxDepth);
						return expr;
					}
					else {
						SExpression subExpression = new SExpression();
						subExpression.parseCanonical = expr.parseCanonical;
						expr.AddValue(ParseExpression(src, subExpression, accumulator, maxDepth));
					}
				}
				else if (c == '#') {
					if (expr == null) {
						throw new System.IO.IOException("invalid input stream at '#'");
					}
					ConsumeUntilSkipWhiteSpace(src, accumulator, '#');
					try {
						expr.AddValue(Hex.Decode(accumulator.ToByteArray()));
					}
					catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
						throw new System.IO.IOException("invalid hex data in S-Expression");
					}
				}
				else if (c == '"') {
					if (expr == null) {
						throw new System.IO.IOException("invalid input stream at '\"'");
					}
					expr.AddValue(new SExpression.QuotedString(Strings.FromByteArray(ReadQuotedString(src))));
				}
				else if (c == ')') {
					return expr;
				}
				else if (c == -1) {
					break;
				}
			}
		}
		finally {
			maxDepth++;
		}
		return expr;
	}

	/// <summary>
	/// Read one canonical expression, leaving what follows it unread: a decrypted protected key is
	/// followed by random padding, which must not be parsed.
	/// </summary>
	internal static SExpression ParseCanonical(InputStream _src, int maxDepth) {
		int c;
		do {
			c = _src.Read();
		} while (c > -1 && c <= ' ');
		if (c != '(') {
			throw new System.IO.IOException("canonical S-Expression does not start with '('");
		}
		SExpression expr = new SExpression();
		expr.parseCanonical = true;
		return ParseExpression(new PushbackInputStream(_src, 2), expr, new ByteArrayOutputStream(), maxDepth - 1);
	}

	/// <summary>
	/// Read a quoted string, the opening quote having been consumed, up to its closing quote, decoding
	/// the escapes libgcrypt writes in advanced format: the C style single letter ones, \xHH and up to
	/// three octal digits. The result is the byte sequence the string stands for, as libgcrypt prints
	/// any byte value (a salt, a nonce, a point) this way when its bytes look like text.
	/// </summary>
	private static byte[] ReadQuotedString(PushbackInputStream src) {
		ByteArrayOutputStream @out = new ByteArrayOutputStream();
		int c;
		while ((c = ReadUnfolded(src)) > -1) {
			if (c == '"') {
				return @out.ToByteArray();
			}
			if (c != '\\') {
				@out.Write(c);
				continue;
			}
			c = ReadUnfolded(src);
			switch (c) {
			case 'b':
				@out.Write('\u0008');
				break;
			case 't':
				@out.Write('\t');
				break;
			case 'v':
				@out.Write(0x0B);
				break;
			case 'n':
				@out.Write('\n');
				break;
			case 'f':
				@out.Write('\u000c');
				break;
			case 'r':
				@out.Write('\r');
				break;
			case 'x':
				{
					int value = 0;
					int digits = 0;
					int h;
					while (digits < 2 && (h = ReadUnfolded(src)) > -1) {
						int digit = Character.Digit((char)h, 16);
						if (digit < 0) {
							src.Unread(h);
							break;
						}
						value = (value << 4) | digit;
						digits++;
					}
					if (digits == 0) {
						throw new System.IO.IOException("invalid hex escape in quoted string in S-Expression");
					}
					@out.Write(value);
					break;
				}
			default:
				if (c >= '0' && c <= '7') {
					int value = c - '0';
					int digits = 1;
					int o;
					while (digits < 3 && (o = ReadUnfolded(src)) > -1) {
						if (o < '0' || o > '7') {
							src.Unread(o);
							break;
						}
						value = (value << 3) | (o - '0');
						digits++;
					}
					if (value > 0xFF) {
						throw new System.IO.IOException("invalid octal escape in quoted string in S-Expression");
					}
					@out.Write(value);
				}
				else if (c > -1) {
					// \" and \\ (and any other escaped character) stand for the character itself.
					@out.Write(c);
				}
				break;
			}
		}
		throw new System.IO.IOException("unterminated quoted string in S-Expression");
	}

	/// <summary>
	/// Read a byte with GnuPG's line folding undone: a long line of a key file is broken by a line end and
	/// one space, which can fall anywhere, including inside a string or an escape. A line end that is part
	/// of a string's value is always written as an escape.
	/// </summary>
	private static int ReadUnfolded(PushbackInputStream src) {
		int c = src.Read();
		while (c == '\n' || c == '\r') {
			int next = src.Read();
			if (c == '\r' && next != '\n') {
				if (next > -1) {
					src.Unread(next);
				}
				return c;
			}
			// a CRLF leaves the LF for the next pass; after a LF one space or tab goes too
			c = (c == '\n' && (next == ' ' || next == '\t')) ? src.Read() : next;
		}
		return c;
	}

	//    private static void consumeUntil(InputStream src, ByteArrayOutputStream accumulator, char item)
	//        throws IOException
	//    {
	//        accumulator.reset();
	//        int c;
	//        while ((c = src.read()) > -1)
	//        {
	//            if (c == item)
	//            {
	//                return;
	//            }
	//            accumulator.write(c);
	//        }
	//    }
	private static void ConsumeUntilSkipWhiteSpace(InputStream src, ByteArrayOutputStream accumulator, char item) {
		accumulator.Reset();
		int c;
		while ((c = src.Read()) > -1) {
			if (c <= ' ') {
				continue;
			}
			if (c == item) {
				return;
			}
			accumulator.Write(c);
		}
	}

	private static int ConsumeUntilSkipCRorLF(InputStream src, ByteArrayOutputStream accumulator, Set<char?> characterSet) {
		accumulator.Reset();
		int c;
		bool lineEnd = false;
		while ((c = src.Read()) > -1) {
			if (lineEnd && c <= 32) {
				lineEnd = false;
				continue;
			}
			if (c == '\n') {
				lineEnd = true;
				continue;
			}
			if (characterSet.Contains(Characters.ValueOf((char)c))) {
				return c;
			}
			accumulator.Write(c);
		}
		return -1;
	}

	public static SExpression.Builder DoBuilder() {
		return new SExpression.Builder();
	}

	public virtual void AddValue(object value) {
		this.values.Add(value);
	}

	public virtual object GetValue(int i) {
		return values.Get(i);
	}

	public virtual string GetString(int i) {
		object val = values.Get(i);
		if (val is byte[]) {
			return Strings.FromUtf8ByteArray((byte[])val);
		}
		return values.Get(i).ToString();
	}

	public virtual int GetInt(int i) {
		return Integer.ParseInt(GetString(i));
	}

	public virtual byte[] GetBytes(int i) {
		object val = values.Get(i);
		if (val is SExpression.QuotedString) {
			// libgcrypt prints a byte value as a quoted string when its bytes look like
			// text; the string holds those bytes, one char per byte. See github #2628.
			return Strings.ToByteArray(((SExpression.QuotedString)val).value);
		}
		return (byte[])val;
	}

	public virtual SExpression GetExpression(int i) {
		return (SExpression)values.Get(i);
	}

	public virtual List<object> Values {
		get {
			return values;
		}
	}

	public virtual bool IsCanonical {
		get {
			return canonical;
		}
	}

	private void SetCanonical(bool canonical) {
		this.canonical = canonical;
	}

	public virtual PgpExtendedKeyAttribute ToAttribute() {
		PgpExtendedKeyAttribute.Builder builder = PgpExtendedKeyAttribute.DoBuilder();
		for (Iterator<object> it = values.Iterator(); it.HasNext(); ) {
			builder.AddAttribute(it.Next());
		}
		return builder.Build();
	}

	public virtual SExpression FilterOut(params string[] keys) {
		HashSet<string> set = new HashSet<string>();
		set.AddAll(Arrays.AsList<string>(keys));
		SExpression expr = new SExpression();
		for (Iterator<object> it = values.Iterator(); it.HasNext(); ) {
			object item = it.Next();
			if (set.Contains(item.ToString())) {
				continue;
			}
			if (item is SExpression) {
				if (!((SExpression)item).values.IsEmpty()) {
					string label = ((SExpression)item).values.Get(0).ToString();
					if (set.Contains(label)) {
						continue;
					}
				}
				expr.values.Add(((SExpression)item).FilterOut(keys));
			}
			else {
				expr.values.Add(item);
			}
		}
		return expr;
	}

	/// <summary>This function expects the labels is in order</summary>
	internal static SExpression BuildExpression(SExpression expression, string[] labels) {
		SExpression rlt = new SExpression();
		rlt.AddValue(labels[0]);
		for (int i = 1; i < labels.Length; ++i) {
			SExpression item = expression.GetExpressionWithLabel(labels[i]);
			if (item != null) {
				rlt.values.Add(item);
			}
		}
		return rlt;
	}

	internal static SExpression BuildExpression(SExpression expr1, SExpression expr2, string[] labels) {
		SExpression rlt = new SExpression();
		rlt.AddValue(labels[0]);
		for (int i = 1; i < labels.Length; ++i) {
			SExpression item = expr1.GetExpressionWithLabel(labels[i]);
			if (item != null) {
				rlt.values.Add(item);
			}
			else {
				item = expr2.GetExpressionWithLabel(labels[i]);
				if (item != null) {
					rlt.values.Add(item);
				}
			}
		}
		return rlt;
	}

	public virtual SExpression FilterIn(params string[] keys) {
		HashSet<string> set = new HashSet<string>();
		set.AddAll(Arrays.AsList<string>(keys));
		SExpression expr = new SExpression();
		for (Iterator<object> it = values.Iterator(); it.HasNext(); ) {
			object item = it.Next();
			if (item is SExpression) {
				if (!((SExpression)item).values.IsEmpty()) {
					string label = ((SExpression)item).values.Get(0).ToString();
					if (!set.Contains(label)) {
						continue;
					}
				}
				expr.values.Add(item);
			}
			else {
				if (!set.Contains(item.ToString())) {
					continue;
				}
				expr.values.Add(item);
			}
		}
		return expr;
	}

	public virtual byte[] ToCanonicalForm() {
		ByteArrayOutputStream bos = new ByteArrayOutputStream();
		try {
			ToCanonicalForm(bos);
		}
		catch (System.Exception ex) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ex)) {
			throw new PgpRuntimeOperationException(ex.Message, ex);
		}
		return bos.ToByteArray();
	}

	public virtual void ToCanonicalForm(OutputStream @out) {
		@out.Write('(');
		for (Iterator<object> it = values.Iterator(); it.HasNext(); ) {
			object value = it.Next();
			if (value is SExpression.QuotedString) {
				byte[] b = Strings.ToByteArray(((SExpression.QuotedString)value).value);
				@out.Write(Strings.ToByteArray(Integer.ToString(b.Length)));
				@out.Write(':');
				@out.Write(b);
			}
			else if (value is string) {
				string s = (string)value;
				@out.Write(Strings.ToByteArray(Integer.ToString(s.Length)));
				@out.Write(':');
				@out.Write(Strings.ToUtf8ByteArray(s));
			}
			else if (value is byte[]) {
				byte[] b = ((byte[])value);
				@out.Write(Strings.ToByteArray(Integer.ToString(b.Length)));
				@out.Write(':');
				@out.Write(b);
			}
			else if (value is SExpression) {
				((SExpression)value).ToCanonicalForm(@out);
			}
			else {
				throw new System.InvalidOperationException("unhandled type " + value.GetType().GetName() + " in value list");
			}
		}
		@out.Write(')');
		@out.Flush();
	}

	/// <summary>Return true if this expression's first value is the passed in label.</summary>
	/// <param name="label">the label to look for.</param>
	/// <returns>
	/// true if the first value is a string, quoted string or octet string equal to label, false otherwise,
	/// including when the expression is empty or starts with a nested expression.
	/// </returns>
	public virtual bool HasLabel(string label) {
		if (values.IsEmpty()) {
			return false;
		}
		object val = values.Get(0);
		if (val is string || val is SExpression.QuotedString) {
			return val.ToString().Equals(label);
		}
		if (val is byte[]) {
			return Strings.FromByteArray((byte[])val).Equals(label);
		}
		return false;
	}

	public virtual SExpression GetExpressionWithLabel(string label) {
		for (Iterator<object> it = values.Iterator(); it.HasNext(); ) {
			object o = it.Next();
			if (o is SExpression) {
				if (((SExpression)o).HasLabel(label)) {
					return (SExpression)o;
				}
			}
		}
		return null;
	}

	public virtual SExpression GetExpressionWithLabelOrFail(string label) {
		for (Iterator<object> it = values.Iterator(); it.HasNext(); ) {
			object o = it.Next();
			if (o is SExpression) {
				if (((SExpression)o).HasLabel(label)) {
					return (SExpression)o;
				}
			}
		}
		throw new System.ArgumentException("label " + label + " was not found");
	}

	public partial class QuotedString {
		internal readonly string value;

		public QuotedString(string value) {
			this.value = value;
		}

		public override string ToString() {
			return value;
		}
	}

	public partial class Builder {
		internal List<object> values = new ArrayList<object>();

		public virtual SExpression.Builder AddValue(object value) {
			values.Add(value);
			return this;
		}

		public virtual SExpression Build() {
			return new SExpression(values);
		}

		public virtual SExpression.Builder AddContent(SExpression other) {
			for (Iterator<object> it = other.values.Iterator(); it.HasNext(); ) {
				values.Add(it.Next());
			}
			return this;
		}
	}
}
