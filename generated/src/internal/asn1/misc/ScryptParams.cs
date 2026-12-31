namespace Org.BouncyCastle.Internal.Asn1.Misc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>RFC 7914 scrypt parameters.</summary>
/// <remarks>
/// <code>
/// scrypt-params ::= SEQUENCE {
///      salt OCTET STRING,
///      costParameter INTEGER (1..MAX),
///      blockSize INTEGER (1..MAX),
///      parallelizationParameter INTEGER (1..MAX),
///      keyLength INTEGER (1..MAX) OPTIONAL
/// }
/// </code>
/// </remarks>
public partial class ScryptParams : Asn1Encodable {
	private readonly byte[] salt;

	private readonly BigInteger costParameter;

	private readonly BigInteger blockSize;

	private readonly BigInteger parallelizationParameter;

	private readonly BigInteger keyLength;

	public ScryptParams(byte[] salt, int costParameter, int blockSize, int parallelizationParameter) : this(salt, BigInteger.ValueOf(costParameter), BigInteger.ValueOf(blockSize), BigInteger.ValueOf(parallelizationParameter), null) {
	}

	public ScryptParams(byte[] salt, int costParameter, int blockSize, int parallelizationParameter, int keyLength) : this(salt, BigInteger.ValueOf(costParameter), BigInteger.ValueOf(blockSize), BigInteger.ValueOf(parallelizationParameter), BigInteger.ValueOf(keyLength)) {
	}

	/// <summary>Base constructor.</summary>
	/// <param name="salt">salt value</param>
	/// <param name="costParameter">specifies the CPU/Memory cost parameter N</param>
	/// <param name="blockSize">block size parameter r</param>
	/// <param name="parallelizationParameter">parallelization parameter</param>
	/// <param name="keyLength">length of key to be derived (in octects)</param>
	public ScryptParams(byte[] salt, BigInteger costParameter, BigInteger blockSize, BigInteger parallelizationParameter, BigInteger keyLength) {
		this.salt = Arrays.Clone(salt);
		this.costParameter = costParameter;
		this.blockSize = blockSize;
		this.parallelizationParameter = parallelizationParameter;
		this.keyLength = keyLength;
	}

	private ScryptParams(Asn1Sequence seq) {
		if (seq.Count != 4 && seq.Count != 5) {
			throw new System.ArgumentException("invalid sequence: size = " + seq.Count);
		}
		this.salt = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).Octets);
		this.costParameter = DerInteger.GetInstance(seq.GetObjectAt(1)).Value;
		this.blockSize = DerInteger.GetInstance(seq.GetObjectAt(2)).Value;
		this.parallelizationParameter = DerInteger.GetInstance(seq.GetObjectAt(3)).Value;
		if (seq.Count == 5) {
			this.keyLength = DerInteger.GetInstance(seq.GetObjectAt(4)).Value;
		}
		else {
			this.keyLength = null;
		}
	}

	public static ScryptParams GetInstance(object o) {
		if (o is ScryptParams) {
			return (ScryptParams)o;
		}
		else if (o != null) {
			return new ScryptParams(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual byte[] Salt {
		get {
			return Arrays.Clone(salt);
		}
	}

	public virtual BigInteger CostParameter {
		get {
			return costParameter;
		}
	}

	public virtual BigInteger BlockSize {
		get {
			return blockSize;
		}
	}

	public virtual BigInteger ParallelizationParameter {
		get {
			return parallelizationParameter;
		}
	}

	/// <summary>Return the length in octets for the derived key.</summary>
	/// <value>length for key to be derived (in octets)</value>
	public virtual BigInteger KeyLength {
		get {
			return keyLength;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(new DerOctetString(salt));
		v.Add(new DerInteger(costParameter));
		v.Add(new DerInteger(blockSize));
		v.Add(new DerInteger(parallelizationParameter));
		if (keyLength != null) {
			v.Add(new DerInteger(keyLength));
		}
		return new DerSequence(v);
	}
}
