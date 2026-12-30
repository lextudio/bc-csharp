namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using PgpMarker = Org.BouncyCastle.Bcpg.OpenPgp.PgpMarker;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;
using PgpPublicKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRing;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PgpUtil = Org.BouncyCastle.Bcpg.OpenPgp.PgpUtil;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Reader for {@link OpenPGPKey OpenPGPKeys} or {@link OpenPGPCertificate OpenPGPCertificates}.
 */
public partial class OpenPgpKeyReader {
	private readonly OpenPgpImplementation implementation;

	private readonly IOpenPgpPolicy policy;

	public OpenPgpKeyReader() : this(OpenPgpImplementation.GetInstance()) {
	}

	public OpenPgpKeyReader(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	public OpenPgpKeyReader(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} from an ASCII armored string.
	 *
	 * @param armored ASCII armored string
	 * @return parsed certificate
	 * @throws IOException if the parsed object is a secret key or if the cert cannot be parsed
	 */
	public virtual OpenPgpCertificate ParseCertificate(string armored) {
		OpenPgpCertificate certificate = ParseKeyOrCertificate(armored);
		if (certificate is OpenPgpKey) {
			throw new System.IO.IOException("Could not parse OpenPGPCertificate: Is OpenPGPKey.");
		}
		return certificate;
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} from an {@link InputStream}.
	 *
	 * @param inputStream ASCII armored or binary input stream
	 * @return parsed certificate
	 * @throws IOException if the parsed object is a secret key or if the cert cannot be parsed
	 */
	public virtual OpenPgpCertificate ParseCertificate(InputStream inputStream) {
		OpenPgpCertificate certificate = ParseKeyOrCertificate(inputStream);
		if (certificate is OpenPgpKey) {
			throw new System.IO.IOException("Could not parse OpenPGPCertificate: Is OpenPGPKey.");
		}
		return certificate;
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} from bytes.
	 *
	 * @param bytes ASCII armored or binary bytes
	 * @return parsed certificate
	 * @throws IOException if the parsed object is a secret key or if the cert cannot be parsed
	 */
	public virtual OpenPgpCertificate ParseCertificate(byte[] bytes) {
		OpenPgpCertificate certificate = ParseKeyOrCertificate(bytes);
		if (certificate is OpenPgpKey) {
			throw new System.IO.IOException("Could not parse OpenPGPCertificate: Is OpenPGPKey.");
		}
		return certificate;
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} or {@link OpenPGPKey} from an ASCII armored string.
	 *
	 * @param armored ASCII armored string
	 * @return parsed certificate or key
	 * @throws IOException if the key or certificate cannot be parsed
	 *
	 * @deprecated use {@link #parseKeyOrCertificate(String)} instead.
	 */
	public virtual OpenPgpCertificate ParseCertificateOrKey(string armored) {
		return ParseKeyOrCertificate(armored);
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} or {@link OpenPGPKey} from an {@link InputStream}.
	 *
	 * @param inputStream input stream containing the ASCII armored or binary key or certificate
	 * @return parsed certificate or key
	 * @throws IOException if the key or certificate cannot be parsed
	 *
	 * @deprecated use {@link #parseKeyOrCertificate(InputStream)} instead.
	 */
	public virtual OpenPgpCertificate ParseCertificateOrKey(InputStream inputStream) {
		return ParseKeyOrCertificate(inputStream);
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} or {@link OpenPGPKey} from bytes.
	 *
	 * @param bytes ASCII armored or binary key or certificate
	 * @return parsed certificate or key
	 * @throws IOException if the key or certificate cannot be parsed
	 *
	 * @deprecated use {@link #parseKeyOrCertificate(byte[])} instead.
	 */
	public virtual OpenPgpCertificate ParseCertificateOrKey(byte[] bytes) {
		return ParseKeyOrCertificate(bytes);
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} or {@link OpenPGPKey} from an ASCII armored string.
	 *
	 * @param armored ASCII armored string
	 * @return parsed certificate or key
	 * @throws IOException if the key or certificate cannot be parsed
	 */
	public virtual OpenPgpCertificate ParseKeyOrCertificate(string armored) {
		return ParseKeyOrCertificate(Strings.ToUtf8ByteArray(armored));
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} or {@link OpenPGPKey} from an {@link InputStream}.
	 *
	 * @param inputStream input stream containing the ASCII armored or binary key or certificate
	 * @return parsed certificate or key
	 * @throws IOException if the key or certificate cannot be parsed
	 */
	public virtual OpenPgpCertificate ParseKeyOrCertificate(InputStream inputStream) {
		return ParseKeyOrCertificate(Streams.ReadAll(inputStream));
	}

	/*
	 * Parse a single {@link OpenPGPCertificate} or {@link OpenPGPKey} from bytes.
	 *
	 * @param bytes ASCII armored or binary key or certificate
	 * @return parsed certificate or key
	 * @throws IOException if the key or certificate cannot be parsed
	 */
	public virtual OpenPgpCertificate ParseKeyOrCertificate(byte[] bytes) {
		ByteArrayInputStream bIn = new ByteArrayInputStream(bytes);
		InputStream decoderStream = PgpUtil.GetDecoderStream(bIn);
		BcpgInputStream pIn = BcpgInputStream.Wrap(decoderStream);
		PgpObjectFactory objectFactory = implementation.PgpObjectFactory(pIn);
		object @object = objectFactory.NextObject();
		while (@object is PgpMarker) {
			@object = objectFactory.NextObject();
		}
		if (@object is PgpSecretKeyRing) {
			return new OpenPgpKey((PgpSecretKeyRing)@object, implementation, policy);
		}
		else if (@object is PgpPublicKeyRing) {
			return new OpenPgpCertificate((PgpPublicKeyRing)@object, implementation, policy);
		}
		else {
			throw new System.IO.IOException("Neither a certificate, nor secret key.");
		}
	}

	/*
	 * Parse an {@link OpenPGPKey} from an ASCII armored string.
	 *
	 * @param armored ASCII armored string
	 * @return parsed key
	 * @throws IOException if the key cannot be parsed.
	 */
	public virtual OpenPgpKey ParseKey(string armored) {
		return ParseKey(Strings.ToUtf8ByteArray(armored));
	}

	/*
	 * Parse an {@link OpenPGPKey} from an {@link InputStream}
	 *
	 * @param inputStream containing the ASCII armored or binary key
	 * @return parsed key
	 * @throws IOException if the key cannot be parsed.
	 */
	public virtual OpenPgpKey ParseKey(InputStream inputStream) {
		return ParseKey(Streams.ReadAll(inputStream));
	}

	/*
	 * Parse an {@link OpenPGPKey} from bytes.
	 *
	 * @param bytes ASCII armored or binary key
	 * @return parsed key
	 * @throws IOException if the key cannot be parsed.
	 */
	public virtual OpenPgpKey ParseKey(byte[] bytes) {
		ByteArrayInputStream bIn = new ByteArrayInputStream(bytes);
		InputStream decoderStream = PgpUtil.GetDecoderStream(bIn);
		BcpgInputStream pIn = BcpgInputStream.Wrap(decoderStream);
		PgpObjectFactory objectFactory = implementation.PgpObjectFactory(pIn);
		object @object = objectFactory.NextObject();
		while (@object is PgpMarker) {
			@object = objectFactory.NextObject();
		}
		if (!(@object is PgpSecretKeyRing)) {
			throw new System.IO.IOException("Not a secret key.");
		}
		PgpSecretKeyRing keyRing = (PgpSecretKeyRing)@object;
		return new OpenPgpKey(keyRing, implementation, policy);
	}

	public virtual List<OpenPgpCertificate> ParseKeysOrCertificates(string armored) {
		return ParseKeysOrCertificates(Strings.ToUtf8ByteArray(armored));
	}

	public virtual List<OpenPgpCertificate> ParseKeysOrCertificates(InputStream inputStream) {
		return ParseKeysOrCertificates(Streams.ReadAll(inputStream));
	}

	public virtual List<OpenPgpCertificate> ParseKeysOrCertificates(byte[] bytes) {
		List<OpenPgpCertificate> certsOrKeys = new ArrayList<OpenPgpCertificate>();
		ByteArrayInputStream bIn = new ByteArrayInputStream(bytes);
		InputStream decoderStream = PgpUtil.GetDecoderStream(bIn);
		// Call getDecoderStream() twice, to make sure the stream is a BufferedInputStreamExt.
		// This is necessary, so that for streams containing multiple concatenated armored blocks of keys,
		//  we parse all of them and do not quit after reading the first one.
		decoderStream = PgpUtil.GetDecoderStream(decoderStream);
		PgpObjectFactory objectFactory = implementation.PgpObjectFactory(decoderStream);
		object @object;
		while ((@object = objectFactory.NextObject()) != null) {
			if (@object is PgpMarker) {
				continue;
			}
			if (@object is PgpSecretKeyRing) {
				certsOrKeys.Add(new OpenPgpKey((PgpSecretKeyRing)@object, implementation, policy));
			}
			else if (@object is PgpPublicKeyRing) {
				certsOrKeys.Add(new OpenPgpCertificate((PgpPublicKeyRing)@object, implementation, policy));
			}
			else {
				throw new System.IO.IOException("Neither a certificate, nor secret key.");
			}
		}
		return certsOrKeys;
	}

	public virtual List<OpenPgpCertificate> ParseCertificates(string armored) {
		return ParseCertificates(Strings.ToUtf8ByteArray(armored));
	}

	public virtual List<OpenPgpCertificate> ParseCertificates(InputStream inputStream) {
		return ParseCertificates(Streams.ReadAll(inputStream));
	}

	public virtual List<OpenPgpCertificate> ParseCertificates(byte[] bytes) {
		List<OpenPgpCertificate> certs = new ArrayList<OpenPgpCertificate>();
		ByteArrayInputStream bIn = new ByteArrayInputStream(bytes);
		InputStream decoderStream = PgpUtil.GetDecoderStream(bIn);
		// Call getDecoderStream() twice, to make sure the stream is a BufferedInputStreamExt.
		// This is necessary, so that for streams containing multiple concatenated armored blocks of certs,
		//  we parse all of them and do not quit after reading the first one.
		decoderStream = PgpUtil.GetDecoderStream(decoderStream);
		PgpObjectFactory objectFactory = implementation.PgpObjectFactory(decoderStream);
		object @object;
		while ((@object = objectFactory.NextObject()) != null) {
			if (@object is PgpMarker) {
				continue;
			}
			else if (@object is PgpPublicKeyRing) {
				certs.Add(new OpenPgpCertificate((PgpPublicKeyRing)@object, implementation, policy));
			}
			else {
				throw new System.IO.IOException("Encountered unexpected packet: " + @object.GetType().GetName());
			}
		}
		return certs;
	}

	public virtual List<OpenPgpKey> ParseKeys(string armored) {
		return ParseKeys(Strings.ToUtf8ByteArray(armored));
	}

	public virtual List<OpenPgpKey> ParseKeys(InputStream inputStream) {
		return ParseKeys(Streams.ReadAll(inputStream));
	}

	public virtual List<OpenPgpKey> ParseKeys(byte[] bytes) {
		List<OpenPgpKey> keys = new ArrayList<OpenPgpKey>();
		ByteArrayInputStream bIn = new ByteArrayInputStream(bytes);
		InputStream decoderStream = PgpUtil.GetDecoderStream(bIn);
		// Call getDecoderStream() twice, to make sure the stream is a BufferedInputStreamExt.
		// This is necessary, so that for streams containing multiple concatenated armored blocks of keys,
		//  we parse all of them and do not quit after reading the first one.
		decoderStream = PgpUtil.GetDecoderStream(decoderStream);
		PgpObjectFactory objectFactory = implementation.PgpObjectFactory(decoderStream);
		object @object;
		while ((@object = objectFactory.NextObject()) != null) {
			if (@object is PgpMarker) {
				continue;
			}
			else if (@object is PgpSecretKeyRing) {
				keys.Add(new OpenPgpKey((PgpSecretKeyRing)@object, implementation, policy));
			}
			else {
				throw new System.IO.IOException("Encountered unexpected packet: " + @object.GetType().GetName());
			}
		}
		return keys;
	}
}
