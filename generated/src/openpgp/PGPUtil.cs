namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using ArmoredInputStream = Org.BouncyCastle.Bcpg.ArmoredInputStream;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Base64 = Org.BouncyCastle.Utilities.Encoders.Base64;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DecoderException = Org.BouncyCastle.Utilities.Encoders.DecoderException;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IGnuObjectIdentifiers = Org.BouncyCastle.Asn1.Gnu.IGnuObjectIdentifiers;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using Integers = Org.BouncyCastle.Utilities.Integers;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;
using ITeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.ITeleTrusTObjectIdentifiers;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

/// <summary>PGP utilities.</summary>
public partial class PgpUtil : IHashAlgorithmTags {
	private static string defProvider = "BC";

	internal sealed class HashMap_1 : HashMap<string, int?> {
		internal HashMap_1() {
			Init_();
		}

		private void Init_() {
			{
				Put("sha1", Integers.ValueOf(IHashAlgorithmTags.Sha1));
				Put("sha224", Integers.ValueOf(IHashAlgorithmTags.Sha224));
				Put("sha256", Integers.ValueOf(IHashAlgorithmTags.Sha256));
				Put("sha384", Integers.ValueOf(IHashAlgorithmTags.Sha384));
				Put("sha512", Integers.ValueOf(IHashAlgorithmTags.Sha512));
				Put("sha3-224", Integers.ValueOf(IHashAlgorithmTags.Sha3_224));
				Put("sha3-256", Integers.ValueOf(IHashAlgorithmTags.Sha3_256));
				Put("sha3-384", Integers.ValueOf(IHashAlgorithmTags.Sha3_384));
				Put("sha3-512", Integers.ValueOf(IHashAlgorithmTags.Sha3_512));
				Put("ripemd160", Integers.ValueOf(IHashAlgorithmTags.Ripemd160));
				Put("rmd160", Integers.ValueOf(IHashAlgorithmTags.Ripemd160));
				Put("md2", Integers.ValueOf(IHashAlgorithmTags.Md2));
				Put("md4", Integers.ValueOf(IHashAlgorithmTags.Md4));
				Put("tiger", Integers.ValueOf(IHashAlgorithmTags.Tiger192));
				Put("haval", Integers.ValueOf(IHashAlgorithmTags.Haval5_160));
				Put("sm3", Integers.ValueOf(IHashAlgorithmTags.Sm3));
				Put("md5", Integers.ValueOf(IHashAlgorithmTags.Md5));
			}
		}
	}

	private static Map<string, int?> nameToHashId = new HashMap_1();

	internal sealed class HashMap_2 : HashMap<DerObjectIdentifier, string> {
		internal HashMap_2() {
			Init_();
		}

		private void Init_() {
			{
				Put(CryptlibObjectIdentifiers.curvey25519, "Curve25519");
				Put(IGnuObjectIdentifiers.Ed25519, "Ed25519Legacy");
				Put(IEdECObjectIdentifiers.id_X25519, "Curve25519");
				Put(IEdECObjectIdentifiers.id_Ed25519, "Ed25519");
				Put(ISecObjectIdentifiers.SecP256r1, "NIST P-256");
				Put(ISecObjectIdentifiers.SecP384r1, "NIST P-384");
				Put(ISecObjectIdentifiers.SecP521r1, "NIST P-521");
				Put(ITeleTrusTObjectIdentifiers.BrainpoolP256R1, "brainpoolP256r1");
				Put(ITeleTrusTObjectIdentifiers.BrainpoolP384R1, "brainpoolP384r1");
				Put(ITeleTrusTObjectIdentifiers.BrainpoolP512R1, "brainpoolP512r1");
			}
		}
	}

	private static Map<DerObjectIdentifier, string> oidToName = new HashMap_2();

	public static DerObjectIdentifier GetDigestIdentifier(int hashAlgorithmId) {
		switch (hashAlgorithmId) {
		case IHashAlgorithmTags.Md5:
			return IPkcsObjectIdentifiers.Md5;
		case IHashAlgorithmTags.Sha1:
			return IX509ObjectIdentifiers.IdSha1;
		case IHashAlgorithmTags.Sha224:
			return INistObjectIdentifiers.IdSha224;
		case IHashAlgorithmTags.Sha256:
			return INistObjectIdentifiers.IdSha256;
		case IHashAlgorithmTags.Sha384:
			return INistObjectIdentifiers.IdSha384;
		case IHashAlgorithmTags.Sha512:
			return INistObjectIdentifiers.IdSha512;
		case IHashAlgorithmTags.Sha3_224:
			return INistObjectIdentifiers.IdSha3_224;
		case IHashAlgorithmTags.Sha3_256:
			return INistObjectIdentifiers.IdSha3_256;
		case IHashAlgorithmTags.Sha3_384:
			return INistObjectIdentifiers.IdSha3_384;
		case IHashAlgorithmTags.Sha3_512:
			return INistObjectIdentifiers.IdSha3_512;
		case IHashAlgorithmTags.Ripemd160:
			return ITeleTrusTObjectIdentifiers.RipeMD128;
		}
		throw new PgpException("unknown hash algorithm id: " + hashAlgorithmId);
	}

	/// <summary>
	/// Return an appropriate name for the hash algorithm represented by the passed
	/// in hash algorithm ID number.
	/// </summary>
	/// <param name="hashAlgorithm">the algorithm ID for a hash algorithm.</param>
	/// <returns>a String representation of the hash name.</returns>
	public static string GetDigestName(int hashAlgorithm) {
		switch (hashAlgorithm) {
		case IHashAlgorithmTags.Sha1:
			return "SHA1";
		case IHashAlgorithmTags.Md2:
			return "MD2";
		case IHashAlgorithmTags.Md5:
			return "MD5";
		case IHashAlgorithmTags.Ripemd160:
			return "RIPEMD160";
		case IHashAlgorithmTags.Sha256:
			return "SHA256";
		case IHashAlgorithmTags.Sha384:
			return "SHA384";
		case IHashAlgorithmTags.Sha512:
			return "SHA512";
		case IHashAlgorithmTags.Sha224:
			return "SHA224";
		case IHashAlgorithmTags.Sha3_256:
		case IHashAlgorithmTags.Sha3_256Old:
			return "SHA3-256";
		case IHashAlgorithmTags.Sha3_384:
			return "SHA3-384";
		case IHashAlgorithmTags.Sha3_512:
		case IHashAlgorithmTags.Sha3_512Old:
			return "SHA3-512";
		case IHashAlgorithmTags.Sha3_224:
			return "SHA3-224";
		case IHashAlgorithmTags.Tiger192:
			return "TIGER";
		default:
			throw new PgpException("unknown hash algorithm tag in getDigestName: " + hashAlgorithm);
		}
	}

	public static int GetDigestIDForName(string name) {
		name = global::Org.BouncyCastle.Utilities.Strings.ToLowerCase(name);
		if (nameToHashId.ContainsKey(name)) {
			return ((int?)nameToHashId.Get(name)).IntValue();
		}
		throw new System.ArgumentException("unable to map " + name + " to a hash id");
	}

	/// <summary>Return the EC curve name for the passed in OID.</summary>
	/// <param name="oid">the EC curve object identifier in the PGP key</param>
	/// <returns>a string representation of the OID.</returns>
	public static string GetCurveName(DerObjectIdentifier oid) {
		string name = (string)oidToName.Get(oid);
		if (name != null) {
			return name;
		}
		// fall back
		return ECNamedCurveTable.GetName(oid);
	}

	/// <summary>
	/// Return an appropriate name for the signature algorithm represented by the passed
	/// in public key and hash algorithm ID numbers.
	/// </summary>
	/// <param name="keyAlgorithm">the algorithm ID for the public key algorithm used in the signature.</param>
	/// <param name="hashAlgorithm">the algorithm ID for the hash algorithm used.</param>
	/// <returns>a String representation of the signature name.</returns>
	public static string GetSignatureName(int keyAlgorithm, int hashAlgorithm) {
		string encAlg;
		switch (keyAlgorithm) {
		case IPublicKeyAlgorithmTags.RsaGeneral:
		case IPublicKeyAlgorithmTags.RsaSign:
			encAlg = "RSA";
			break;
		case IPublicKeyAlgorithmTags.Dsa:
			encAlg = "DSA";
			break;
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		// in some malformed cases.
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			encAlg = "ElGamal";
			break;
		default:
			throw new PgpException("unknown algorithm tag in signature:" + keyAlgorithm);
		}
		return GetDigestName(hashAlgorithm) + "with" + encAlg;
	}

	/// <summary>
	/// Return an appropriate name for the symmetric algorithm represented by the passed
	/// in symmetric algorithm ID number.
	/// </summary>
	/// <param name="algorithm">the algorithm ID for a symmetric cipher.</param>
	/// <returns>a String representation of the cipher name.</returns>
	public static string GetSymmetricCipherName(int algorithm) {
		switch (algorithm) {
		case ISymmetricKeyAlgorithmTags.Null:
			return null;
		case ISymmetricKeyAlgorithmTags.TripleDes:
			return "DESEDE";
		case ISymmetricKeyAlgorithmTags.Idea:
			return "IDEA";
		case ISymmetricKeyAlgorithmTags.Cast5:
			return "CAST5";
		case ISymmetricKeyAlgorithmTags.Blowfish:
			return "Blowfish";
		case ISymmetricKeyAlgorithmTags.Safer:
			return "SAFER";
		case ISymmetricKeyAlgorithmTags.Des:
			return "DES";
		case ISymmetricKeyAlgorithmTags.Aes128:
		case ISymmetricKeyAlgorithmTags.Aes192:
		case ISymmetricKeyAlgorithmTags.Aes256:
			return "AES";
		case ISymmetricKeyAlgorithmTags.Camellia128:
		case ISymmetricKeyAlgorithmTags.Camellia192:
		case ISymmetricKeyAlgorithmTags.Camellia256:
			return "Camellia";
		case ISymmetricKeyAlgorithmTags.Twofish:
			return "Twofish";
		default:
			throw new System.ArgumentException("unknown symmetric algorithm: " + algorithm);
		}
	}

	/// <summary>
	/// Return the JCA/JCE provider that will be used by factory classes in situations where a
	/// provider must be determined on the fly.
	/// </summary>
	/// <value>the name of the default provider.</value>
	/// <remarks>Deprecated. unused</remarks>
	public static string DefaultProvider {
		get {
			// TODO: no longer used.
			return defProvider;
		}
		set {
			defProvider = value;
		}
	}

	internal static MPInteger[] DsaSigToMpi(byte[] encoding) {
		DerInteger i1;
		DerInteger i2;
		try {
			Asn1Sequence s = Asn1Sequence.GetInstance(encoding);
			i1 = DerInteger.GetInstance(s.GetObjectAt(0));
			i2 = DerInteger.GetInstance(s.GetObjectAt(1));
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new PgpException("exception decoding signature", e);
		}
		return new MPInteger[] { new MPInteger(i1.Value), new MPInteger(i2.Value) };
	}

	/// <summary>Return true if the byte[] blob probably represents key ring data.</summary>
	/// <returns>true if data likely represents a key ring stream.</returns>
	public static bool IsKeyRing(byte[] blob) {
		BcpgInputStream bIn = new BcpgInputStream(new ByteArrayInputStream(blob));
		int tag = ((int)bIn.NextPacketTag());
		return tag == IPacketTags.PUBLIC_KEY || tag == IPacketTags.PublicSubkey || tag == IPacketTags.SecretKey || tag == IPacketTags.SecretSubkey;
	}

	/// <summary>Return true if the byte[] blob probably represents key box data.</summary>
	/// <returns>true if data likely represents a key box stream.</returns>
	public static bool IsKeyBox(byte[] data) {
		if (data.Length < 12) {
			return false;
		}
		InputStream bIn = new ByteArrayInputStream(data);
		// skip size and headers
		for (int i = 0; i != 8; i++) {
			bIn.Read();
		}
		return bIn.Read() == 'K' && bIn.Read() == 'B' && bIn.Read() == 'X' && bIn.Read() == 'f';
	}

	/// <summary>
	/// Generates a random key for a <see cref="ISymmetricKeyAlgorithmTags">symmetric encryption algorithm</see>
	/// .
	/// </summary>
	/// <param name="algorithm">the symmetric key algorithm identifier.</param>
	/// <param name="random">a source of random data.</param>
	/// <returns>a key of the length required by the specified encryption algorithm.</returns>
	/// <exception cref="PgpException">if the encryption algorithm is unknown.</exception>
	public static byte[] MakeRandomKey(int algorithm, SecureRandom random) {
		int keySize;
		try {
			keySize = SymmetricKeyUtilities.GetKeyLengthInBits((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(algorithm));
		}
		catch (System.ArgumentException e) {
			throw new PgpException("unknown symmetric algorithm: " + algorithm);
		}
		byte[] keyBytes = new byte[(keySize + 7) / 8];
		random.NextBytes(keyBytes);
		return keyBytes;
	}

	/// <summary>Write out the contents of the provided file as a literal data packet.</summary>
	/// <param name="out">the stream to write the literal data to.</param>
	/// <param name="fileType">the <see cref="PgpLiteralData"/> type to use for the file data.</param>
	/// <param name="file">the file to write the contents of.</param>
	/// <remarks>
	/// Throws <c>IOException</c> if an error occurs reading the file or writing to the output stream.
	/// </remarks>
	public static void WriteFileToLiteralData(OutputStream @out, char fileType, File file) {
		PgpLiteralDataGenerator lData = new PgpLiteralDataGenerator();
		OutputStream pOut = lData.Open(@out, fileType, file);
		PipeFileContents(file, pOut, 32768);
	}

	/// <summary>
	/// Write out the contents of the provided file as a literal data packet in partial packet
	/// format.
	/// </summary>
	/// <param name="out">the stream to write the literal data to.</param>
	/// <param name="fileType">the <see cref="PgpLiteralData"/> type to use for the file data.</param>
	/// <param name="file">the file to write the contents of.</param>
	/// <param name="buffer">buffer to be used to chunk the file into partial packets.</param>
	/// <seealso cref="PgpLiteralDataGenerator.Open"/>
	/// <remarks>
	/// Throws <c>IOException</c> if an error occurs reading the file or writing to the output stream.
	/// </remarks>
	public static void WriteFileToLiteralData(OutputStream @out, char fileType, File file, byte[] buffer) {
		PgpLiteralDataGenerator lData = new PgpLiteralDataGenerator();
		OutputStream pOut = Org.BouncyCastle.Sharpen.OutputStream.From(lData.Open(@out, fileType, file.GetName(), Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(file.LastModified())), buffer));
		PipeFileContents(file, pOut, buffer.Length);
	}

	internal static void PipeFileContents(File file, OutputStream pOut, int bufferSize) {
		byte[] buf = new byte[bufferSize];
		FileInputStream @in = new FileInputStream(file);
		try {
			int len;
			while ((len = @in.ReadInto(buf)) > 0) {
				pOut.Write(buf, 0, len);
			}
			pOut.Close();
		}
		finally {
			Arrays.Fill(buf, unchecked((byte)(0)));
			try {
				@in.Close();
			}
			catch (System.IO.IOException ignored) {
				// ignore...
			}
		}
	}

	private const int READ_AHEAD = 60;

	private static bool IsPossiblyBase64(int ch) {
		return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || (ch == '+') || (ch == '/') || (ch == '\r') || (ch == '\n');
	}

	/// <summary>Obtains a stream that can be used to read PGP data from the provided stream.</summary>
	/// <param name="in">the stream to be checked and possibly wrapped.</param>
	/// <returns>a stream that will return PGP binary encoded data.</returns>
	/// <remarks>
	/// <para>
	/// If the initial bytes of the underlying stream are binary PGP encodings, then the stream will
	/// be returned directly, otherwise an <see cref="ArmoredInputStream"/> is used to wrap the provided
	/// stream and remove ASCII-Armored encoding.
	/// </para><para>Throws <c>IOException</c> if an error occurs reading the stream, or initialising the
	///                     <see cref="ArmoredInputStream"/>.</para>
	/// </remarks>
	public static InputStream GetDecoderStream(InputStream @in) {
		if (!@in.MarkSupported()) {
			@in = new PgpUtil.BufferedInputStreamExt(@in);
		}
		@in.Mark(READ_AHEAD);
		int ch = @in.Read();
		if ((ch & 0x80) != 0) {
			@in.Reset();
			return @in;
		}
		else {
			if (!IsPossiblyBase64(ch)) {
				@in.Reset();
				return new ArmoredInputStream(@in);
			}
			byte[] buf = new byte[READ_AHEAD];
			int count = 1;
			int index = 1;
			buf[0] = (byte)ch;
			while (count != READ_AHEAD && (ch = @in.Read()) >= 0) {
				if (!IsPossiblyBase64(ch)) {
					@in.Reset();
					return new ArmoredInputStream(@in);
				}
				if (ch != '\n' && ch != '\r') {
					buf[index++] = (byte)ch;
				}
				count++;
			}
			@in.Reset();
			//
			// nothing but new lines, little else, assume regular armoring
			//
			if (index < 4) {
				return new ArmoredInputStream(@in);
			}
			//
			// test our non-blank data
			//
			byte[] firstBlock = new byte[8];
			JavaSystem.Arraycopy(buf, 0, firstBlock, 0, firstBlock.Length);
			try {
				byte[] decoded = Base64.Decode(firstBlock);
				//
				// it's a base64 PGP block.
				//
				if ((decoded[0] & 0x80) != 0) {
					return new ArmoredInputStream(@in, false);
				}
				return new ArmoredInputStream(@in);
			}
			catch (DecoderException e) {
				throw Exceptions.IoException(e.Message, e);
			}
		}
	}

	internal partial class BufferedInputStreamExt : BufferedInputStream {
		internal BufferedInputStreamExt(InputStream input) : base(input) {
		}

		public override int Available() {
			lock (this) {
				int result = base.Available();
				if (result < 0) {
					result = Integer.MAX_VALUE;
				}
				return result;
			}
		}
	}
}
