using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Misc
{
    partial class Cast5CbcParameters
    {

        /// <summary>Return an <see cref="Cast5CbcParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Cast5CbcParameters"/>.</returns>
        public static Cast5CbcParameters GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Cast5CbcParameters(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Cast5CbcParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Cast5CbcParameters"/>.</returns>
        public static Cast5CbcParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Cast5CbcParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the IV.</summary>
        public byte[] GetIV() => Arrays.Clone(iv.GetOctets());

        private static bool IsDefaultIV(Asn1OctetString iv)
        {
            return iv.GetOctetsLength() == 8
                && Arrays.AreAllZeroes(iv.GetOctets(), 0, 8);
        }
    }
}
