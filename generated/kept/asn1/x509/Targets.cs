namespace Org.BouncyCastle.Asn1.X509
{
    partial class Targets
    {

        /// <summary>Return an <see cref="Targets"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Targets"/>.</returns>
        public static Targets GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Targets(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Targets"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Targets"/>.</returns>
        public static Targets GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Targets(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
