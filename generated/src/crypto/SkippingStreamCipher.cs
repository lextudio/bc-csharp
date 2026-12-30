namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * General interface for a stream cipher that supports skipping.
 */
public partial interface ISkippingStreamCipher : IStreamCipher, ISkippingCipher {
}
