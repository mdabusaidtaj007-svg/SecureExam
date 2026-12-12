            if factor:
                fp=factor
                fq=n//factor
                fd=mod_inverse(e,(fp-1)*(fq-1))
                recovered=b"".join(pow(c,fd,n).to_bytes(4,"big") for c in encrypted)
                st.success("WEAK KEY BROKEN — modulus factored successfully.")
                st.write(f"**n:** `{n}`")
                st.write(f"**p:** `{fp}`")
                st.write(f"**q:** `{fq}`")
                st.write(f"**Recovered private exponent d:** `{fd}`")
                st.write(f"**Time taken:** `{elapsed:.6f} seconds`")
                st.write("**Original AES key:**")
                st.code(sample_key.hex())
                st.write("**Recovered AES key:**")
                st.code(recovered.hex())
                st.write("Key recovery successful:", recovered==sample_key)
            else:
                st.error("Factorization did not complete.")

    # -------------------- NEW: REAL RSA-2048 TEST --------------------
    st.divider()
    st.subheader("🔐 Real RSA-2048 Security Test")
    st.caption("Tests the selected Exam Controller's actual public modulus using trial division. The run stops after 60 seconds.")

    real_controllers = get_users("Exam Controller")
    if not real_controllers:
        st.warning("No Exam Controller account found.")
    else:
        selected_controller = st.selectbox(
            "Select real Exam Controller",
            real_controllers,
            format_func=lambda x: x["name"],
            key="real_rsa2048_controller"
        )
        real_n = int(selected_controller["rsa_n"])
        real_e = int(selected_controller["rsa_e"])
        bits = real_n.bit_length()

        col1, col2 = st.columns(2)
        col1.metric("RSA modulus size", f"{bits} bits")
        col2.metric("Public exponent", str(real_e))

        with st.expander("View controller public modulus"):
            st.code(str(real_n))

        if bits < 2000:
            st.warning(f"This account has a {bits}-bit modulus, not a 2048-bit modulus.")
        elif st.button("⚔️ Run 60-second RSA-2048 attack test", type="primary", key="rsa2048_attack"):
            started = time.perf_counter()
            deadline = started + 60.0
            divisor = 3
            factor = None
            attempts = 0
            progress = st.progress(0.0)
            status = st.empty()
            status.info("Trial division running. It will stop after 60 seconds.")

            if real_n % 2 == 0:
                factor = 2

            while factor is None and divisor * divisor <= real_n:
                if time.perf_counter() >= deadline:
                    break
                if real_n % divisor == 0:
                    factor = divisor
                    break
                divisor += 2
                attempts += 1
                if attempts % 50000 == 0:
                    elapsed_now = time.perf_counter() - started
                    progress.progress(min(elapsed_now / 60.0, 1.0))
                    status.write(f"Elapsed: {elapsed_now:.1f}s · Divisors tested: {attempts:,}")

            elapsed = time.perf_counter() - started
            progress.progress(1.0)

            if factor is not None:
                st.error("MODULUS FACTORED — a divisor was found.")
                st.write(f"p = `{factor}`")
                st.write(f"q = `{real_n // factor}`")
                st.write(f"Time taken: `{elapsed:.4f} seconds`")
            else:
                st.success("RSA-2048 NOT FACTORED within the 60-second limit.")
                st.metric("Time taken", f"{elapsed:.2f} seconds")
                st.metric("Odd divisors tested", f"{attempts:,}")
                if elapsed > 0 and attempts > 0:
                    rate = attempts / elapsed
                    log10_divisions = 0.5 * math.log10(real_n)
                    log10_seconds = log10_divisions - math.log10(rate)
                    log10_years = log10_seconds - math.log10(365.25 * 24 * 60 * 60)
                    st.write("**Estimated full trial-division search**")
                    st.code(f"Approximately 10^{log10_divisions:.2f} candidate divisions")
                    st.code(f"At the observed rate: approximately 10^{log10_years:.2f} years")
                st.info("This demonstrates that simple trial division did not factor this modulus within 60 seconds. The extrapolation is not a proof of mathematical impossibility and does not measure every factoring algorithm.")

st.sidebar.markdown("---")
st.sidebar.caption("SecureExam · Educational cryptography project")
