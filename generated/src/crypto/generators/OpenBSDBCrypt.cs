namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Password hashing scheme BCrypt,
/// designed by Niels Provos and David Mazières, using the
/// String format and the Base64 encoding
/// of the reference implementation on OpenBSD.
/// </summary>
/// <remarks>
/// Passwords are encoded using UTF-8 when provided as char[]. Encoded passwords longer than
/// 72 bytes are truncated and all remaining bytes are ignored.
/// </remarks>
public partial class OpenBsdBCrypt {
	private static readonly byte[] encodingTable;

	/*
	 * set up the decoding table.
	 */
	private static readonly byte[] decodingTable;

	private const string defaultVersion = "2y";

	private static readonly Set<string> allowedVersions;

	private OpenBsdBCrypt() {
	}

	/// <summary>
	/// Creates a 60 character Bcrypt String, including
	/// version, cost factor, salt and hash, separated by '$' using version
	/// '2y'.
	/// </summary>
	/// <param name="cost">the cost factor, treated as an exponent of 2</param>
	/// <param name="salt">a 16 byte salt</param>
	/// <param name="password">the password</param>
	/// <returns>a 60 character Bcrypt String</returns>
	public static string Generate(char[] password, byte[] salt, int cost) {
		return Generate(defaultVersion, password, salt, cost);
	}

	/// <summary>
	/// Creates a 60 character Bcrypt String, including
	/// version, cost factor, salt and hash, separated by '$' using version
	/// '2y'.
	/// </summary>
	/// <param name="cost">the cost factor, treated as an exponent of 2</param>
	/// <param name="salt">a 16 byte salt</param>
	/// <param name="password">the password</param>
	/// <returns>a 60 character Bcrypt String</returns>
	public static string Generate(byte[] password, byte[] salt, int cost) {
		return Generate(defaultVersion, password, salt, cost);
	}

	/// <summary>
	/// Creates a 60 character Bcrypt String, including
	/// version, cost factor, salt and hash, separated by '$'
	/// </summary>
	/// <param name="version">the version, may be 2b, 2y or 2a. (2a is not backwards compatible.)</param>
	/// <param name="cost">the cost factor, treated as an exponent of 2</param>
	/// <param name="salt">a 16 byte salt</param>
	/// <param name="password">the password</param>
	/// <returns>a 60 character Bcrypt String</returns>
	public static string Generate(string version, char[] password, byte[] salt, int cost) {
		if (password == null) {
			throw new System.ArgumentException("Password required.");
		}
		return DoGenerate(version, Strings.ToUtf8ByteArray(password), salt, cost);
	}

	/// <summary>
	/// Creates a 60 character Bcrypt String, including
	/// version, cost factor, salt and hash, separated by '$'
	/// </summary>
	/// <param name="version">the version, may be 2b, 2y or 2a. (2a is not backwards compatible.)</param>
	/// <param name="cost">the cost factor, treated as an exponent of 2</param>
	/// <param name="salt">a 16 byte salt</param>
	/// <param name="password">the password already encoded as a byte array.</param>
	/// <returns>a 60 character Bcrypt String</returns>
	public static string Generate(string version, byte[] password, byte[] salt, int cost) {
		if (password == null) {
			throw new System.ArgumentException("Password required.");
		}
		return DoGenerate(version, Arrays.Clone(password), salt, cost);
	}

	/// <summary>
	/// Creates a 60 character Bcrypt String, including
	/// version, cost factor, salt and hash, separated by '$'
	/// </summary>
	/// <param name="version">the version, may be 2b, 2y or 2a. (2a is not backwards compatible.)</param>
	/// <param name="cost">the cost factor, treated as an exponent of 2</param>
	/// <param name="salt">a 16 byte salt</param>
	/// <param name="psw">the password</param>
	/// <returns>a 60 character Bcrypt String</returns>
	private static string DoGenerate(string version, byte[] psw, byte[] salt, int cost) {
		if (!allowedVersions.Contains(version)) {
			throw new System.ArgumentException("Version " + version + " is not accepted by this implementation.");
		}
		if (salt == null) {
			throw new System.ArgumentException("Salt required.");
		}
		else if (salt.Length != 16) {
			throw new DataLengthException("16 byte salt required: " + salt.Length);
		}
		if (cost < 4 || cost > 31) {
			throw new System.ArgumentException("Invalid cost factor.");
		}
		// 0 termination:
		int tmpLen = JavaMath.Min(BCrypt.MAX_PASSWORD_BYTES, psw.Length + 1);
		byte[] tmp = Arrays.CopyOf(psw, tmpLen);
		Arrays.Clear(psw);
		string rv = CreateBcryptString(version, tmp, salt, cost);
		Arrays.Clear(tmp);
		return rv;
	}

	/// <summary>Checks if a password corresponds to a 60 character Bcrypt String</summary>
	/// <param name="bcryptString">
	/// a 60 character Bcrypt String, including
	///                     version, cost factor, salt and hash,
	///                     separated by '$'
	/// </param>
	/// <param name="password">the password as an array of chars</param>
	/// <returns>
	/// true if the password corresponds to the
	/// Bcrypt String, otherwise false
	/// </returns>
	public static bool CheckPassword(string bcryptString, char[] password) {
		if (password == null) {
			throw new System.ArgumentException("Missing password.");
		}
		return DoCheckPassword(bcryptString, Strings.ToUtf8ByteArray(password));
	}

	/// <summary>Checks if a password corresponds to a 60 character Bcrypt String</summary>
	/// <param name="bcryptString">
	/// a 60 character Bcrypt String, including
	///                     version, cost factor, salt and hash,
	///                     separated by '$'
	/// </param>
	/// <param name="password">the password as an array of bytes</param>
	/// <returns>
	/// true if the password corresponds to the
	/// Bcrypt String, otherwise false
	/// </returns>
	public static bool CheckPassword(string bcryptString, byte[] password) {
		if (password == null) {
			throw new System.ArgumentException("Missing password.");
		}
		return DoCheckPassword(bcryptString, Arrays.Clone(password));
	}

	/// <summary>Checks if a password corresponds to a 60 character Bcrypt String</summary>
	/// <param name="bcryptString">
	/// a 60 character Bcrypt String, including
	///                     version, cost factor, salt and hash,
	///                     separated by '$'
	/// </param>
	/// <param name="password">the password as an array of chars</param>
	/// <returns>
	/// true if the password corresponds to the
	/// Bcrypt String, otherwise false
	/// </returns>
	private static bool DoCheckPassword(string bcryptString, byte[] password) {
		if (bcryptString == null) {
			throw new System.ArgumentException("Missing bcryptString.");
		}
		if (bcryptString[1] != '2') {
			throw new System.ArgumentException("not a Bcrypt string");
		}
		// validate bcryptString:
		int sLength = bcryptString.Length;
		if (sLength != 60 && !(sLength == 59 && bcryptString[2] == '$')) {
			throw new DataLengthException("Bcrypt String length: " + sLength + ", 60 required.");
		}
		if (bcryptString[2] == '$') {
			if (bcryptString[0] != '$' || bcryptString[5] != '$') {
				throw new System.ArgumentException("Invalid Bcrypt String format.");
			}
		}
		else {
			if (bcryptString[0] != '$' || bcryptString[3] != '$' || bcryptString[6] != '$') {
				throw new System.ArgumentException("Invalid Bcrypt String format.");
			}
		}
		string version;
		int @base;
		if (bcryptString[2] == '$') {
			version = bcryptString.SubstringTo(1, 2);
			@base = 3;
		}
		else {
			version = bcryptString.SubstringTo(1, 3);
			@base = 4;
		}
		if (!allowedVersions.Contains(version)) {
			throw new System.ArgumentException("Bcrypt version '" + version + "' is not supported by this implementation");
		}
		int cost = 0;
		string costStr = bcryptString.SubstringTo(@base, @base + 2);
		try {
			cost = Integer.ParseInt(costStr);
		}
		catch (NumberFormatException nfe) {
			throw new System.ArgumentException("Invalid cost factor: " + costStr);
		}
		if (cost < 4 || cost > 31) {
			throw new System.ArgumentException("Invalid cost factor: " + cost + ", 4 < cost < 31 expected.");
		}
		// check password:
		byte[] salt = DecodeSaltString(bcryptString.SubstringTo(bcryptString.LastIndexOfOrdinal('$') + 1, sLength - 31));
		string newBcryptString = DoGenerate(version, password, salt, cost);
		return Strings.ConstantTimeAreEqual(bcryptString, newBcryptString);
	}

	/// <summary>
	/// Creates a 60 character Bcrypt String, including
	/// version, cost factor, salt and hash, separated by '$'
	/// </summary>
	/// <param name="version">the version, 2y,2b or 2a. (2a is not backwards compatible.)</param>
	/// <param name="cost">the cost factor, treated as an exponent of 2</param>
	/// <param name="salt">a 16 byte salt</param>
	/// <param name="password">the password</param>
	/// <returns>a 60 character Bcrypt String</returns>
	private static string CreateBcryptString(string version, byte[] password, byte[] salt, int cost) {
		if (!allowedVersions.Contains(version)) {
			throw new System.ArgumentException("Version " + version + " is not accepted by this implementation.");
		}
		StringBuilder sb = new StringBuilder(60);
		sb.Append('$');
		sb.Append(version);
		sb.Append('$');
		sb.Append(cost < 10 ? ("0" + cost) : Integer.ToString(cost));
		sb.Append('$');
		EncodeData(sb, salt);
		// password is already terminated by doGenerate / doCheckPassword above, so pass false.
		byte[] key = BCrypt.Generate(password, salt, cost, false);
		EncodeData(sb, key);
		return sb.ToString();
	}

	/*
	 * encode the input data producing a Bcrypt base 64 String.
	 *
	 * @param     a byte representation of the salt or the password
	 * @return     the Bcrypt base64 String
	 */
	private static void EncodeData(StringBuilder sb, byte[] data) {
		if (data.Length != 24 && data.Length != 16) {
			throw new DataLengthException("Invalid length: " + data.Length + ", 24 for key or 16 for salt expected");
		}
		bool salt = false;
		if (data.Length == 16) {
			salt = true;
			byte[] tmp = new byte[18];
			// zero padding
			JavaSystem.Arraycopy(data, 0, tmp, 0, data.Length);
			data = tmp;
		}
		else {
			data[data.Length - 1] = unchecked((byte)(0));
		}
		int len = data.Length;
		int a1;
		int a2;
		int a3;
		int i;
		for (i = 0; i < len; i += 3) {
			a1 = data[i] & 0xff;
			a2 = data[i + 1] & 0xff;
			// lgtm [java/index-out-of-bounds]
			a3 = data[i + 2] & 0xff;
			// lgtm [java/index-out-of-bounds]
			sb.Append(unchecked((char)(sbyte)encodingTable[(a1 >>> 2) & 0x3f]));
			sb.Append(unchecked((char)(sbyte)encodingTable[((a1 << 4) | (a2 >>> 4)) & 0x3f]));
			sb.Append(unchecked((char)(sbyte)encodingTable[((a2 << 2) | (a3 >>> 6)) & 0x3f]));
			sb.Append(unchecked((char)(sbyte)encodingTable[a3 & 0x3f]));
		}
		if (salt == true) {
			sb.SetLength(sb.Length() - 2);
		}
		else {
			sb.SetLength(sb.Length() - 1);
		}
	}

	/*
	 * decodes the bcrypt base 64 encoded SaltString
	 *
	 * @param         a 22 character Bcrypt base 64 encoded String
	 * @return         the 16 byte salt
	 * @throws        DataLengthException if the length
	 *                 of parameter is not 22
	 * @throws        InvalidArgumentException if the parameter
	 *                 contains a value other than from Bcrypts base 64 encoding table
	 */
	private static byte[] DecodeSaltString(string saltString) {
		char[] saltChars = saltString.ToCharArray();
		ByteArrayOutputStream @out = new ByteArrayOutputStream(16);
		byte b1;
		byte b2;
		byte b3;
		byte b4;
		if (saltChars.Length != 22) {
			throw new DataLengthException("Invalid base64 salt length: " + saltChars.Length + " , 22 required.");
		}
		// check String for invalid characters:
		for (int i = 0; i < saltChars.Length; i++) {
			int value = saltChars[i];
			if (value > 122 || value < 46 || (value > 57 && value < 65)) {
				throw new System.ArgumentException("Salt string contains invalid character: " + value);
			}
		}
		// Padding: add two '\u0000'
		char[] tmp = new char[22 + 2];
		JavaSystem.Arraycopy(saltChars, 0, tmp, 0, saltChars.Length);
		saltChars = tmp;
		int len = saltChars.Length;
		for (int i = 0; i < len; i += 4) {
			// suppress LGTM warnings index-out-of-bounds since the loop increments i by 4
			b1 = decodingTable[saltChars[i]];
			b2 = decodingTable[saltChars[i + 1]];
			// lgtm [java/index-out-of-bounds]
			b3 = decodingTable[saltChars[i + 2]];
			// lgtm [java/index-out-of-bounds]
			b4 = decodingTable[saltChars[i + 3]];
			// lgtm [java/index-out-of-bounds]
			@out.Write(((sbyte)b1 << 2) | ((sbyte)b2 >> 4));
			@out.Write(((sbyte)b2 << 4) | ((sbyte)b3 >> 2));
			@out.Write(((sbyte)b3 << 6) | (sbyte)b4);
		}
		byte[] saltBytes = @out.ToByteArray();
		// truncate:
		byte[] tmpSalt = new byte[16];
		JavaSystem.Arraycopy(saltBytes, 0, tmpSalt, 0, tmpSalt.Length);
		saltBytes = tmpSalt;
		return saltBytes;
	}

	static OpenBsdBCrypt() {
		encodingTable = new byte[] { unchecked((byte)('.')), unchecked((byte)('/')), unchecked((byte)('A')), unchecked((byte)('B')), unchecked((byte)('C')), unchecked((byte)('D')), unchecked((byte)('E')), unchecked((byte)('F')), unchecked((byte)('G')), unchecked((byte)('H')), unchecked((byte)('I')), unchecked((byte)('J')), unchecked((byte)('K')), unchecked((byte)('L')), unchecked((byte)('M')), unchecked((byte)('N')), unchecked((byte)('O')), unchecked((byte)('P')), unchecked((byte)('Q')), unchecked((byte)('R')), unchecked((byte)('S')), unchecked((byte)('T')), unchecked((byte)('U')), unchecked((byte)('V')), unchecked((byte)('W')), unchecked((byte)('X')), unchecked((byte)('Y')), unchecked((byte)('Z')), unchecked((byte)('a')), unchecked((byte)('b')), unchecked((byte)('c')), unchecked((byte)('d')), unchecked((byte)('e')), unchecked((byte)('f')), unchecked((byte)('g')), unchecked((byte)('h')), unchecked((byte)('i')), unchecked((byte)('j')), unchecked((byte)('k')), unchecked((byte)('l')), unchecked((byte)('m')), unchecked((byte)('n')), unchecked((byte)('o')), unchecked((byte)('p')), unchecked((byte)('q')), unchecked((byte)('r')), unchecked((byte)('s')), unchecked((byte)('t')), unchecked((byte)('u')), unchecked((byte)('v')), unchecked((byte)('w')), unchecked((byte)('x')), unchecked((byte)('y')), unchecked((byte)('z')), unchecked((byte)('0')), unchecked((byte)('1')), unchecked((byte)('2')), unchecked((byte)('3')), unchecked((byte)('4')), unchecked((byte)('5')), unchecked((byte)('6')), unchecked((byte)('7')), unchecked((byte)('8')), unchecked((byte)('9')) };
		decodingTable = new byte[128];
		allowedVersions = new HashSet<string>();
		{
			// Presently just the Bcrypt versions.
			allowedVersions.Add("2");
			allowedVersions.Add("2x");
			allowedVersions.Add("2a");
			allowedVersions.Add("2y");
			allowedVersions.Add("2b");
			for (int i = 0; i < decodingTable.Length; i++) {
				decodingTable[i] = unchecked((byte)(0xff));
			}
			for (int i = 0; i < encodingTable.Length; i++) {
				decodingTable[(sbyte)encodingTable[i]] = (byte)i;
			}
		}
	}
}
