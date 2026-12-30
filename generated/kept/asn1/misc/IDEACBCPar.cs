using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Misc
{
    partial class IdeaCbcPar
    {

        /// <summary>Return an <see cref="IdeaCbcPar"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="IdeaCbcPar"/>.</returns>
        public static IdeaCbcPar GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new IdeaCbcPar(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="IdeaCbcPar"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="IdeaCbcPar"/>.</returns>
        public static IdeaCbcPar GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new IdeaCbcPar(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Create a new <see cref="IdeaCbcPar"/>.</summary>
        public IdeaCbcPar()
            : this(iv: null)
        {
        }

        /// <summary>Return the IV.</summary>
        public byte[] GetIV() => Arrays.Clone(iv?.GetOctets());
    }
}
