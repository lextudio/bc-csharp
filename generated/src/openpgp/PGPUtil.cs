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
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using GnuObjectIdentifiers = Org.BouncyCastle.Asn1.Gnu.GnuObjectIdentifiers;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using Integers = Org.BouncyCastle.Utilities.Integers;
using MPInteger = Org.BouncyCastle.Bcpg.MPInteger;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using SecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;
using TeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.TeleTrusTObjectIdentifiers;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;

/*
 * PGP utilities.
 */
public partial class PgpUtil : IHashAlgorithmTags {
	private static string defProvider = "BC";

	internal sealed class HashMap_1 : HashMap<string, int?> {
		internal HashMap_1() {
			Init_();
		}

		private void Init_() {
			{
				Put("sha1", Integers.ValueOf(IHashAlgorithmTags.SHA1));
				Put("sha224", Integers.ValueOf(IHashAlgorithmTags.SHA224));
				Put("sha256", Integers.ValueOf(IHashAlgorithmTags.SHA256));
				Put("sha384", Integers.ValueOf(IHashAlgorithmTags.SHA384));
				Put("sha512", Integers.ValueOf(IHashAlgorithmTags.SHA512));
				Put("sha3-224", Integers.ValueOf(IHashAlgorithmTags.SHA3_224));
				Put("sha3-256", Integers.ValueOf(IHashAlgorithmTags.SHA3_256));
				Put("sha3-384", Integers.ValueOf(IHashAlgorithmTags.SHA3_384));
				Put("sha3-512", Integers.ValueOf(IHashAlgorithmTags.SHA3_512));
				Put("ripemd160", Integers.ValueOf(IHashAlgorithmTags.RIPEMD160));
				Put("rmd160", Integers.ValueOf(IHashAlgorithmTags.RIPEMD160));
				Put("md2", Integers.ValueOf(IHashAlgorithmTags.MD2));
				Put("md4", Integers.ValueOf(IHashAlgorithmTags.MD4));
				Put("tiger", Integers.ValueOf(IHashAlgorithmTags.TIGER_192));
				Put("haval", Integers.ValueOf(IHashAlgorithmTags.HAVAL_5_160));
				Put("sm3", Integers.ValueOf(IHashAlgorithmTags.SM3));
				Put("md5", Integers.ValueOf(IHashAlgorithmTags.MD5));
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
				Put(GnuObjectIdentifiers.Ed25519, "Ed25519Legacy");
				Put(EdECObjectIdentifiers.id_X25519, "Curve25519");
				Put(EdECObjectIdentifiers.id_Ed25519, "Ed25519");
				Put(SecObjectIdentifiers.SecP256r1, "NIST P-256");
				Put(SecObjectIdentifiers.SecP384r1, "NIST P-384");
				Put(SecObjectIdentifiers.SecP521r1, "NIST P-521");
				Put(TeleTrusTObjectIdentifiers.BrainpoolP256R1, "brainpoolP256r1");
				Put(TeleTrusTObjectIdentifiers.BrainpoolP384R1, "brainpoolP384r1");
				Put(TeleTrusTObjectIdentifiers.BrainpoolP512R1, "brainpoolP512r1");
			}
		}
	}

	private static Map<DerObjectIdentifier, string> oidToName = new HashMap_2();

	public static DerObjectIdentifier GetDigestIdentifier(int hashAlgorithmId) {
		switch (hashAlgorithmId) {
		case IHashAlgorithmTags.MD5:
			return PkcsObjectIdentifiers.MD5;
		case IHashAlgorithmTags.SHA1:
			return X509ObjectIdentifiers.IdSha1;
		case IHashAlgorithmTags.SHA224:
			return NistObjectIdentifiers.IdSha224;
		case IHashAlgorithmTags.SHA256:
			return NistObjectIdentifiers.IdSha256;
		case IHashAlgorithmTags.SHA384:
			return NistObjectIdentifiers.IdSha384;
		case IHashAlgorithmTags.SHA512:
			return NistObjectIdentifiers.IdSha512;
		case IHashAlgorithmTags.SHA3_224:
			return NistObjectIdentifiers.IdSha3_224;
		case IHashAlgorithmTags.SHA3_256:
			return NistObjectIdentifiers.IdSha3_256;
		case IHashAlgorithmTags.SHA3_384:
			return NistObjectIdentifiers.IdSha3_384;
		case IHashAlgorithmTags.SHA3_512:
			return NistObjectIdentifiers.IdSha3_512;
		case IHashAlgorithmTags.RIPEMD160:
			return TeleTrusTObjectIdentifiers.RipeMD128;
		}
		throw new PgpException("unknown hash algorithm id: " + hashAlgorithmId);
	}

	/*
	 * Return an appropriate name for the hash algorithm represented by the passed
	 * in hash algorithm ID number.
	 *
	 * @param hashAlgorithm the algorithm ID for a hash algorithm.
	 * @return a String representation of the hash name.
	 */
	public static string GetDigestName(int hashAlgorithm) {
		switch (hashAlgorithm) {
		case IHashAlgorithmTags.SHA1:
			return "SHA1";
		case IHashAlgorithmTags.MD2:
			return "MD2";
		case IHashAlgorithmTags.MD5:
			return "MD5";
		case IHashAlgorithmTags.RIPEMD160:
			return "RIPEMD160";
		case IHashAlgorithmTags.SHA256:
			return "SHA256";
		case IHashAlgorithmTags.SHA384:
			return "SHA384";
		case IHashAlgorithmTags.SHA512:
			return "SHA512";
		case IHashAlgorithmTags.SHA224:
			return "SHA224";
		case IHashAlgorithmTags.SHA3_256:
		case IHashAlgorithmTags.SHA3_256_OLD:
			return "SHA3-256";
		case IHashAlgorithmTags.SHA3_384:
			return "SHA3-384";
		case IHashAlgorithmTags.SHA3_512:
		case IHashAlgorithmTags.SHA3_512_OLD:
			return "SHA3-512";
		case IHashAlgorithmTags.SHA3_224:
			return "SHA3-224";
		case IHashAlgorithmTags.TIGER_192:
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

	/*
	 * Return the EC curve name for the passed in OID.
	 *
	 * @param oid the EC curve object identifier in the PGP key
	 * @return a string representation of the OID.
	 */
	public static string GetCurveName(DerObjectIdentifier oid) {
		string name = (string)oidToName.Get(oid);
		if (name != null) {
			return name;
		}
		// fall back
		return ECNamedCurveTable.GetName(oid);
	}

	/*
	 * Return an appropriate name for the signature algorithm represented by the passed
	 * in public key and hash algorithm ID numbers.
	 *
	 * @param keyAlgorithm  the algorithm ID for the public key algorithm used in the signature.
	 * @param hashAlgorithm the algorithm ID for the hash algorithm used.
	 * @return a String representation of the signature name.
	 */
	public static string GetSignatureName(int keyAlgorithm, int hashAlgorithm) {
		string encAlg;
		switch (keyAlgorithm) {
		case IPublicKeyAlgorithmTags.RSA_GENERAL:
		case IPublicKeyAlgorithmTags.RSA_SIGN:
			encAlg = "RSA";
			break;
		case IPublicKeyAlgorithmTags.DSA:
			encAlg = "DSA";
			break;
		case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
		// in some malformed cases.
		case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
			encAlg = "ElGamal";
			break;
		default:
			throw new PgpException("unknown algorithm tag in signature:" + keyAlgorithm);
		}
		return GetDigestName(hashAlgorithm) + "with" + encAlg;
	}

	/*
	 * Return an appropriate name for the symmetric algorithm represented by the passed
	 * in symmetric algorithm ID number.
	 *
	 * @param algorithm the algorithm ID for a symmetric cipher.
	 * @return a String representation of the cipher name.
	 */
	public static string GetSymmetricCipherName(int algorithm) {
		switch (algorithm) {
		case ISymmetricKeyAlgorithmTags.NULL:
			return null;
		case ISymmetricKeyAlgorithmTags.TRIPLE_DES:
			return "DESEDE";
		case ISymmetricKeyAlgorithmTags.IDEA:
			return "IDEA";
		case ISymmetricKeyAlgorithmTags.CAST5:
			return "CAST5";
		case ISymmetricKeyAlgorithmTags.BLOWFISH:
			return "Blowfish";
		case ISymmetricKeyAlgorithmTags.SAFER:
			return "SAFER";
		case ISymmetricKeyAlgorithmTags.DES:
			return "DES";
		case ISymmetricKeyAlgorithmTags.AES_128:
		case ISymmetricKeyAlgorithmTags.AES_192:
		case ISymmetricKeyAlgorithmTags.AES_256:
			return "AES";
		case ISymmetricKeyAlgorithmTags.CAMELLIA_128:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_192:
		case ISymmetricKeyAlgorithmTags.CAMELLIA_256:
			return "Camellia";
		case ISymmetricKeyAlgorithmTags.TWOFISH:
			return "Twofish";
		default:
			throw new System.ArgumentException("unknown symmetric algorithm: " + algorithm);
		}
	}

	/*
	 * Return the JCA/JCE provider that will be used by factory classes in situations where a
	 * provider must be determined on the fly.
	 *
	 * @return the name of the default provider.
	 * @deprecated unused
	 */
	public static string GetDefaultProvider() {
		// TODO: no longer used.
		return defProvider;
	}

	/*
	 * Set the provider to be used by the package when it is necessary to find one on the fly.
	 *
	 * @param provider the name of the JCA/JCE provider to use by default.
	 * @deprecated unused
	 */
	public static void SetDefaultProvider(string provider) {
		defProvider = provider;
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

	/*
	 * Return true if the byte[] blob probably represents key ring data.
	 *
	 * @return true if data likely represents a key ring stream.
	 */
	public static bool IsKeyRing(byte[] blob) {
		BcpgInputStream bIn = new BcpgInputStream(new ByteArrayInputStream(blob));
		int tag = ((int)bIn.NextPacketTag());
		return tag == IPacketTags.PUBLIC_KEY || tag == IPacketTags.PUBLIC_SUBKEY || tag == IPacketTags.SECRET_KEY || tag == IPacketTags.SECRET_SUBKEY;
	}

	/*
	 * Return true if the byte[] blob probably represents key box data.
	 *
	 * @return true if data likely represents a key box stream.
	 */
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

	/*
	 * Generates a random key for a {@link SymmetricKeyAlgorithmTags symmetric encryption algorithm}
	 * .
	 *
	 * @param algorithm the symmetric key algorithm identifier.
	 * @param random    a source of random data.
	 * @return a key of the length required by the specified encryption algorithm.
	 * @throws PGPException if the encryption algorithm is unknown.
	 */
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

	/*
	 * Write out the contents of the provided file as a literal data packet.
	 *
	 * @param out      the stream to write the literal data to.
	 * @param fileType the {@link PGPLiteralData} type to use for the file data.
	 * @param file     the file to write the contents of.
	 * @throws IOException if an error occurs reading the file or writing to the output stream.
	 */
	public static void WriteFileToLiteralData(OutputStream @out, char fileType, File file) {
		PgpLiteralDataGenerator lData = new PgpLiteralDataGenerator();
		OutputStream pOut = lData.Open(@out, fileType, file);
		PipeFileContents(file, pOut, 32768);
	}

	/*
	 * Write out the contents of the provided file as a literal data packet in partial packet
	 * format.
	 *
	 * @param out      the stream to write the literal data to.
	 * @param fileType the {@link PGPLiteralData} type to use for the file data.
	 * @param file     the file to write the contents of.
	 * @param buffer   buffer to be used to chunk the file into partial packets.
	 * @throws IOException if an error occurs reading the file or writing to the output stream.
	 * @see PGPLiteralDataGenerator#open(OutputStream, char, String, Date, byte[])
	 */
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

	/*
	 * Obtains a stream that can be used to read PGP data from the provided stream.
	 * <p>
	 * If the initial bytes of the underlying stream are binary PGP encodings, then the stream will
	 * be returned directly, otherwise an {@link ArmoredInputStream} is used to wrap the provided
	 * stream and remove ASCII-Armored encoding.
	 * </p>
	 *
	 * @param in the stream to be checked and possibly wrapped.
	 * @return a stream that will return PGP binary encoded data.
	 * @throws IOException if an error occurs reading the stream, or initialising the
	 *                     {@link ArmoredInputStream}.
	 */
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
