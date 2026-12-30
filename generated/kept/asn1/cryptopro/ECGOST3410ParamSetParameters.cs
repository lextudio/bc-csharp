using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.CryptoPro
{
    partial class ECGost3410ParamSetParameters
    {

        /// <summary>Return an <see cref="ECGost3410ParamSetParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ECGost3410ParamSetParameters"/>.</returns>
        public static ECGost3410ParamSetParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new ECGost3410ParamSetParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }

        /// <summary>Gets the b.</summary>
        public BigInteger B => b.PositiveValue;

        int X => x.IntPositiveValueExact;

        /// <summary>Gets the y.</summary>
        public BigInteger Y => y.PositiveValue;
    }
}
