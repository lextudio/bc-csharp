namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;
using IEncodableDigest = Org.BouncyCastle.Crypto.Digests.IEncodableDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>
/// Extended digest which provides the ability to store state and
/// provide an encoding.
/// </summary>
public partial interface ISavableDigest : IExtendedDigest, IEncodableDigest, IMemoable {
}
