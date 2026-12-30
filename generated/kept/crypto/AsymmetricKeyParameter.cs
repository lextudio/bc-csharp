namespace Org.BouncyCastle.Crypto
{
    partial class AsymmetricKeyParameter
    {

        /// <inheritdoc/>
        public override bool Equals(object obj) => obj is AsymmetricKeyParameter that && Equals(that);

        /// <summary>Determine whether these parameters are equal to another instance.</summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>true if the parameters are equal, false otherwise.</returns>
        protected bool Equals(AsymmetricKeyParameter other) => privateKey == other.privateKey;

        /// <inheritdoc/>
        public override int GetHashCode() => privateKey.GetHashCode();
    }
}
