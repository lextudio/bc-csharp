namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>General interface for a stream cipher that supports skipping.</summary>
public partial interface ISkippingStreamCipher : IStreamCipher, ISkippingCipher {
}
