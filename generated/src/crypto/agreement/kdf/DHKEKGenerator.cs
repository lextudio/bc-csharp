namespace Org.BouncyCastle.Crypto.Agreement.Kdf;

using Org.BouncyCastle.Sharpen;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DigestOutputStream = Org.BouncyCastle.Crypto.Io.DigestOutputStream;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeySpecificInfo = Org.BouncyCastle.Asn1.X9.KeySpecificInfo;
using OtherInfo = Org.BouncyCastle.Asn1.X9.OtherInfo;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>RFC 2631 Diffie-hellman KEK derivation function.</summary>
public partial class DHKekGenerator : IDerivationFunction {
	private readonly IDigest digest;

	private DerObjectIdentifier algorithm;

	private int keySize;

	private byte[] z;

	private byte[] extraInfo;

	public DHKekGenerator(IDigest digest) {
		this.digest = digest;
	}

	public virtual void Init(IDerivationParameters param) {
		DHKdfParameters @params = (DHKdfParameters)param;
		this.algorithm = @params.Algorithm;
		this.keySize = @params.KeySize;
		this.z = @params.GetZ();
		this.extraInfo = @params.GetExtraInfo();
	}

	public virtual IDigest Digest {
		get {
			return digest;
		}
	}

	public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
		if ((@out.Length - len) < outOff) {
			throw new OutputLengthException("output buffer too small");
		}
		digest.Reset();
		int outputLength = len;
		int digestSize = digest.GetDigestSize();
		// NOTE: This limit isn't reachable for current array lengths
		if (outputLength > ((1L << 32) - 1) * digestSize) {
			throw new System.ArgumentException("Output length too large");
		}
		int counter32 = 0;
		byte[] counterOctets = new byte[4];
		Asn1OctetString counter = DerOctetString.WithContents(counterOctets);
		KeySpecificInfo keyInfo = new KeySpecificInfo(algorithm, counter);
		Asn1OctetString partyAInfo = DerOctetString.WithContentsOptional(extraInfo);
		Asn1OctetString suppPubInfo = DerOctetString.WithContents(Pack.IntToBigEndian(keySize));
		OtherInfo otherInfo = new OtherInfo(keyInfo, partyAInfo, suppPubInfo);
		DigestOutputStream digestSink = new DigestOutputStream(digest);
		while (len > 0) {
			digest.BlockUpdate(z, 0, z.Length);
			try {
				// NOTE: Modify counterOctets in-situ since counter is private to this method
				Pack.IntToBigEndian(++counter32, counterOctets);
				otherInfo.EncodeTo(digestSink, IAsn1Encoding.Der);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalArgumentException("unable to encode parameter info", e);
			}
			if (len < digestSize) {
				byte[] tmp = new byte[digestSize];
				digest.DoFinal(tmp, 0);
				JavaSystem.Arraycopy(tmp, 0, @out, outOff, len);
				break;
			}
			digest.DoFinal(@out, outOff);
			outOff += digestSize;
			len -= digestSize;
		}
		return outputLength;
	}
}
