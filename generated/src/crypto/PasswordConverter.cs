namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Standard char[] to byte[] converters for password based derivation algorithms.
 */
public abstract partial class PasswordConverter : Org.BouncyCastle.Sharpen.Enum, ICharToByteConverter {
	internal sealed class PasswordConverter_1 : PasswordConverter {
		internal PasswordConverter_1() {
		}

		public override string GetType() {
			return "ASCII";
		}

		public override byte[] Convert(char[] password) {
			return PbeParametersGenerator.Pkcs5PasswordToBytes(password);
		}
	}

	/*
	 * Do a straight char[] to 8 bit conversion.
	 */
	public static readonly PasswordConverter Ascii = (PasswordConverter)new PasswordConverter_1().Init("ASCII", 0);

	internal sealed class PasswordConverter_2 : PasswordConverter {
		internal PasswordConverter_2() {
		}

		public override string GetType() {
			return "UTF8";
		}

		public override byte[] Convert(char[] password) {
			return PbeParametersGenerator.Pkcs5PasswordToUtf8Bytes(password);
		}
	}

	/*
	 * Do a char[] conversion by producing UTF-8 data.
	 */
	public static readonly PasswordConverter Utf8 = (PasswordConverter)new PasswordConverter_2().Init("UTF8", 1);

	internal sealed class PasswordConverter_3 : PasswordConverter {
		internal PasswordConverter_3() {
		}

		public override string GetType() {
			return "PKCS12";
		}

		public override byte[] Convert(char[] password) {
			return PbeParametersGenerator.Pkcs12PasswordToBytes(password);
		}
	}

	/*
	 * Do char[] to BMP conversion (i.e. 2 bytes per character).
	 */
	public static readonly PasswordConverter Pkcs12 = (PasswordConverter)new PasswordConverter_3().Init("PKCS12", 2);

	private static readonly PasswordConverter[] values_ = { Ascii, Utf8, Pkcs12 };

	public static PasswordConverter[] Values() {
		return (PasswordConverter[])values_.Clone();
	}

	public static PasswordConverter ValueOf(string name) {
		return (PasswordConverter)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(PasswordConverter), name);
	}

	public abstract byte[] Convert(char[] a0);

	public abstract string GetType();
}
