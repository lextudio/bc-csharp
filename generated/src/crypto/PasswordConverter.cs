namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Standard char[] to byte[] converters for password based derivation algorithms.</summary>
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

	/// <summary>Do a straight char[] to 8 bit conversion.</summary>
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

	/// <summary>Do a char[] conversion by producing UTF-8 data.</summary>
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

	/// <summary>Do char[] to BMP conversion (i.e. 2 bytes per character).</summary>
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
