namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using Integers = Org.BouncyCastle.Utilities.Integers;

/// <summary>
/// A C509 AlgorithmIdentifier, either a registered CBOR int or an unwrapped CBOR OID
/// (RFC 9090) optionally followed by the DER-encoded parameters as a CBOR byte string
/// (Sections 3.1.3 and 3.1.7 of draft-ietf-cose-cbor-encoded-cert-21):
/// </summary>
/// <remarks>
/// <code>
/// AlgorithmIdentifier = int / ~oid / [ algorithm: ~oid, parameters: bytes ]
/// </code>
/// The meaning of a registered int depends on which registry the field draws from
/// (signature algorithms, Section 8.14, or public key algorithms, Section 8.15), so
/// instances are created through the registry-specific factory methods, and every
/// instance carries its resolved X.509 <see cref="AlgorithmIdentifier"/>.
/// </remarks>
public partial class C509AlgorithmIdentifier {
	private readonly int? value;

	private readonly DerObjectIdentifier oid;

	private readonly byte[] parameters;

	private readonly AlgorithmIdentifier x509AlgorithmIdentifier;

	private readonly int? registryValue;

	private C509AlgorithmIdentifier(int? value, DerObjectIdentifier oid, byte[] parameters, AlgorithmIdentifier x509AlgorithmIdentifier, int? registryValue) {
		this.value = value;
		this.oid = oid;
		this.parameters = parameters;
		this.x509AlgorithmIdentifier = x509AlgorithmIdentifier;
		this.registryValue = registryValue;
	}

	/// <summary>
	/// Build the C509 form of a signature AlgorithmIdentifier, using the registered int
	/// where the C509 Signature Algorithms Registry (Section 8.14) has an entry for it,
	/// and the unwrapped CBOR OID form otherwise.
	/// </summary>
	public static C509AlgorithmIdentifier ForSignatureAlgorithm(AlgorithmIdentifier algorithm) {
		return ForAlgorithm(algorithm, C509SignatureAlgorithm.GetValue(algorithm));
	}

	/// <summary>
	/// Build the C509 form of a subject public key AlgorithmIdentifier, using the
	/// registered int where the C509 Public Key Algorithms Registry (Section 8.15) has
	/// an entry for it, and the unwrapped CBOR OID form otherwise.
	/// </summary>
	public static C509AlgorithmIdentifier ForPublicKeyAlgorithm(AlgorithmIdentifier algorithm) {
		return ForAlgorithm(algorithm, C509PublicKeyAlgorithm.GetValue(algorithm));
	}

	private static C509AlgorithmIdentifier ForAlgorithm(AlgorithmIdentifier algorithm, int? registryValue) {
		if (registryValue != null) {
			return new C509AlgorithmIdentifier(registryValue, null, null, algorithm, registryValue);
		}
		byte[] @params = null;
		if (algorithm.Parameters != null) {
			try {
				@params = algorithm.Parameters.ToAsn1Object().GetEncoded(IAsn1Encoding.Der);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("unable to encode algorithm parameters", e);
			}
		}
		return new C509AlgorithmIdentifier(null, algorithm.Algorithm, @params, algorithm, null);
	}

	/// <summary>
	/// Parse a signature AlgorithmIdentifier, resolving registered ints against the
	/// C509 Signature Algorithms Registry (Section 8.14).
	/// </summary>
	internal static C509AlgorithmIdentifier ParseSignatureAlgorithm(CborDecoder @in) {
		return Parse(@in, true);
	}

	/// <summary>
	/// Parse a subject public key AlgorithmIdentifier, resolving registered ints
	/// against the C509 Public Key Algorithms Registry (Section 8.15).
	/// </summary>
	internal static C509AlgorithmIdentifier ParsePublicKeyAlgorithm(CborDecoder @in) {
		return Parse(@in, false);
	}

	private static C509AlgorithmIdentifier Parse(CborDecoder @in, bool signatureRegistry) {
		int major = @in.PeekMajorType();
		if (major == CborType.UnsignedInteger || major == CborType.NegativeInteger) {
			int value = @in.ReadInt();
			AlgorithmIdentifier algId = signatureRegistry ? C509SignatureAlgorithm.GetAlgorithmIdentifier(value) : C509PublicKeyAlgorithm.GetAlgorithmIdentifier(value);
			if (algId == null) {
				throw new System.IO.IOException("unknown C509 " + (signatureRegistry ? "signature" : "public key") + " algorithm value: " + value);
			}
			int? boxed = Integers.ValueOf(value);
			return new C509AlgorithmIdentifier(boxed, null, null, algId, boxed);
		}
		DerObjectIdentifier oid;
		byte[] @params = null;
		if (major == CborType.Array) {
			int count = @in.ReadArrayHeader();
			if (count != 2) {
				throw new System.IO.IOException("C509 AlgorithmIdentifier array must have 2 elements");
			}
			oid = C509Oids.FromContents(@in.ReadByteString());
			@params = @in.ReadByteString();
			if (@params.Length == 0) {
				throw new System.IO.IOException("C509 AlgorithmIdentifier parameters cannot be empty");
			}
		}
		else if (major == CborType.ByteString) {
			oid = C509Oids.FromContents(@in.ReadByteString());
		}
		else {
			throw new System.IO.IOException("C509 AlgorithmIdentifier expected, found major type " + major);
		}
		AlgorithmIdentifier algId_1;
		try {
			algId_1 = (@params == null) ? new AlgorithmIdentifier(oid) : new AlgorithmIdentifier(oid, Asn1Object.FromByteArray(@params));
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("malformed C509 AlgorithmIdentifier parameters", e);
		}
		int? registryValue = signatureRegistry ? C509SignatureAlgorithm.GetValue(algId_1) : C509PublicKeyAlgorithm.GetValue(algId_1);
		return new C509AlgorithmIdentifier(null, oid, @params, algId_1, registryValue);
	}

	internal virtual void EncodeTo(CborEncoder @out) {
		if (value != null) {
			@out.WriteInteger(value.IntValue());
		}
		else if (parameters != null) {
			@out.WriteArrayHeader(2);
			@out.WriteByteString(C509Oids.ToContents(oid));
			@out.WriteByteString(parameters);
		}
		else {
			@out.WriteByteString(C509Oids.ToContents(oid));
		}
	}

	/// <summary>Return true if this identifier is carried as a registered CBOR int on the wire.</summary>
	public virtual bool IsRegisteredValue {
		get {
			return value != null;
		}
	}

	/// <summary>
	/// Return the registry value for the algorithm this identifier resolves to, whether
	/// it is carried as an int or as an OID whose AlgorithmIdentifier matches a registry
	/// entry, or null when the algorithm is not registered.
	/// </summary>
	public virtual int? RegistryValue {
		get {
			return registryValue;
		}
	}

	/// <summary>Return the X.509 AlgorithmIdentifier this identifier stands for.</summary>
	public virtual AlgorithmIdentifier ToX509AlgorithmIdentifier() {
		return x509AlgorithmIdentifier;
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (!(o is C509AlgorithmIdentifier)) {
			return false;
		}
		C509AlgorithmIdentifier other = (C509AlgorithmIdentifier)o;
		if (value != null) {
			return value.Equals(other.value);
		}
		return other.value == null && oid.Equals(other.oid) && Arrays.AreEqual(parameters, other.parameters);
	}

	public override int GetHashCode() {
		if (value != null) {
			return value.IntValue();
		}
		return oid.GetHashCode() ^ Arrays.HashCode(parameters);
	}
}
