/*
 * fuzz.c
 * CLI wrapper around the RL-based protocol fuzzer (fuzzer/rl/train_protocol.py).
 * Dispatches to the Python RL trainer, which supports DICOM and 5G protocols.
 * (The former GAN/ML generation modes have been removed.)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_PCAP_OUTPUT_DIR "fuzzer/data/pcap_output"
#define DEFAULT_TIMESTEPS "20000"
#define DEFAULT_FUZZ_MODE "hybrid"
#define DEFAULT_PROTOCOL "dicom"
#define DEFAULT_CALLED_AE "ORTHANC"
#define DEFAULT_CALLING_AE "FUZZER"

int fuzz(int argc, char **argv) {
    // Custom help
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        printf("fuzz --mode rl [<Option>]\n");
        printf("RL-based protocol fuzzing (DICOM + 5G).\n");
        printf("Option:\n");
        printf("\t--mode rl              : RL fuzzing (only supported mode)\n");
        printf("\t--protocol <name>      : Protocol to fuzz (default: %s)\n", DEFAULT_PROTOCOL);
        printf("\t                         dicom|sbi|ngap|ngap_nas|pfcp|gtpu|ella_api\n");
        printf("\t--fuzz-mode <mode>     : Action mode (default: %s)\n", DEFAULT_FUZZ_MODE);
        printf("\t  Modes: semantic, aggressive, state, session, hybrid\n");
        printf("\t--target-host <ip>     : Target server IP/hostname\n");
        printf("\t--target-port <port>   : Target port (default: protocol-specific)\n");
        printf("\t--called-ae <name>     : DICOM: Called AE title (default: %s)\n", DEFAULT_CALLED_AE);
        printf("\t--calling-ae <name>    : DICOM: Calling AE title (default: %s)\n", DEFAULT_CALLING_AE);
        printf("\t--timesteps <N>        : RL training timesteps (default: %s)\n", DEFAULT_TIMESTEPS);
        printf("\t--model-path <path>    : Output path for the trained model\n");
        printf("\t--pcap-output <dir>    : Output dir for generated PCAPs (default: %s)\n", DEFAULT_PCAP_OUTPUT_DIR);
        printf("\t--n-test <N>           : Number of test episodes (default: 10)\n");
        printf("\t--exploration <float>  : Novel-combo exploration rate 0.0-1.0 (default: 0.15)\n");
        printf("\t--test                 : Run test episodes after training\n");
        printf("\t--list-protocols       : List available protocol adapters, then exit\n");
        printf("\t-h                     : Prints this help, then exits.\n");
        printf("\nEnvironment Variables:\n");
        printf("\tPYTHON                 : Python interpreter to use (default: python3)\n");
        printf("\t                         Example: export PYTHON=/path/to/venv/bin/python3\n");
        printf("\nExamples:\n");
        printf("\t# DICOM hybrid fuzzing\n");
        printf("\tfuzz --mode rl --protocol dicom --fuzz-mode hybrid \\\n");
        printf("\t    --target-host 127.0.0.1 --target-port 4242 \\\n");
        printf("\t    --called-ae ORTHANC --timesteps 20000 --test\n");
        printf("\n\t# 5G PFCP fuzzing\n");
        printf("\tfuzz --mode rl --protocol pfcp --target-host 127.0.0.7 --target-port 8805\n");
        printf("\n\t# List available protocols\n");
        printf("\tfuzz --mode rl --list-protocols\n");
        return 0;
    }

    // Defaults
    char *pcap_output_dir = DEFAULT_PCAP_OUTPUT_DIR;
    char *timesteps = DEFAULT_TIMESTEPS;
    char *mode = "rl";
    int i;

    char *model_path = NULL;
    char *target_host = NULL;
    char *target_port = NULL;  // NULL = use protocol default

    char *fuzz_protocol = DEFAULT_PROTOCOL;
    char *fuzz_mode = DEFAULT_FUZZ_MODE;
    char *called_ae = DEFAULT_CALLED_AE;
    char *calling_ae = DEFAULT_CALLING_AE;
    char *n_test = "10";
    char *exploration_rate = "0.15";
    int do_test = 0;
    int list_protocols = 0;

    // Parse options
    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mode") == 0 && i+1 < argc) {
            mode = argv[++i];
        } else if (strcmp(argv[i], "--pcap-output") == 0 && i+1 < argc) {
            pcap_output_dir = argv[++i];
        } else if (strcmp(argv[i], "--model-path") == 0 && i+1 < argc) {
            model_path = argv[++i];
        } else if (strcmp(argv[i], "--target-host") == 0 && i+1 < argc) {
            target_host = argv[++i];
        } else if (strcmp(argv[i], "--target-port") == 0 && i+1 < argc) {
            target_port = argv[++i];
        } else if (strcmp(argv[i], "--protocol") == 0 && i+1 < argc) {
            fuzz_protocol = argv[++i];
        } else if (strcmp(argv[i], "--fuzz-mode") == 0 && i+1 < argc) {
            fuzz_mode = argv[++i];
        } else if (strcmp(argv[i], "--called-ae") == 0 && i+1 < argc) {
            called_ae = argv[++i];
        } else if (strcmp(argv[i], "--calling-ae") == 0 && i+1 < argc) {
            calling_ae = argv[++i];
        } else if ((strcmp(argv[i], "--timesteps") == 0 || strcmp(argv[i], "--samples") == 0) && i+1 < argc) {
            timesteps = argv[++i];
        } else if (strcmp(argv[i], "--n-test") == 0 && i+1 < argc) {
            n_test = argv[++i];
        } else if (strcmp(argv[i], "--exploration") == 0 && i+1 < argc) {
            exploration_rate = argv[++i];
        } else if (strcmp(argv[i], "--test") == 0) {
            do_test = 1;
        } else if (strcmp(argv[i], "--list-protocols") == 0) {
            list_protocols = 1;
        }
    }

    if (strcmp(mode, "rl") != 0) {
        fprintf(stderr, "[networkfuzzer:fuzz] Only '--mode rl' is supported "
                        "(GAN/ML generation modes were removed). Run 'fuzz -h'.\n");
        return EXIT_FAILURE;
    }

    const char *python = getenv("PYTHON");
    if (!python || !python[0]) python = "python3";

    char ml_cmd[4096];
    int ret;

    // --list-protocols short-circuits.
    if (list_protocols) {
        snprintf(ml_cmd, sizeof(ml_cmd),
            "%s -m fuzzer.rl.train_protocol --list-protocols", python);
        printf("[networkfuzzer:fuzz] %s\n", ml_cmd);
        return system(ml_cmd);
    }

    snprintf(ml_cmd, sizeof(ml_cmd), "mkdir -p %s fuzzer/data/models", pcap_output_dir);
    system(ml_cmd);

    if (!model_path) {
        snprintf(ml_cmd, sizeof(ml_cmd), "fuzzer/data/models/rl_%s_%s",
                 fuzz_protocol, fuzz_mode);
        model_path = strdup(ml_cmd);
    }

    snprintf(ml_cmd, sizeof(ml_cmd),
        "%s -m fuzzer.rl.train_protocol --protocol %s --mode %s "
        "--timesteps %s --model-out %s --output-dir %s",
        python, fuzz_protocol, fuzz_mode, timesteps, model_path, pcap_output_dir);

    if (target_host) {
        char extra[512];
        if (target_port)
            snprintf(extra, sizeof(extra), " --target-host %s --target-port %s",
                     target_host, target_port);
        else
            snprintf(extra, sizeof(extra), " --target-host %s", target_host);
        strcat(ml_cmd, extra);
    }

    if (strcmp(fuzz_protocol, "dicom") == 0) {
        char dicom_opts[256];
        snprintf(dicom_opts, sizeof(dicom_opts),
                 " --called-ae %s --calling-ae %s", called_ae, calling_ae);
        strcat(ml_cmd, dicom_opts);
    }

    if (exploration_rate && strcmp(exploration_rate, "0.15") != 0) {
        char explore_opts[64];
        snprintf(explore_opts, sizeof(explore_opts), " --exploration-rate %s", exploration_rate);
        strcat(ml_cmd, explore_opts);
    }

    if (do_test) {
        char test_opts[128];
        snprintf(test_opts, sizeof(test_opts), " --test --n-test %s", n_test);
        strcat(ml_cmd, test_opts);
    }

    printf("[networkfuzzer:fuzz] RL fuzzing: %s\n", ml_cmd);
    ret = system(ml_cmd);
    if (ret != 0) {
        fprintf(stderr, "[networkfuzzer:fuzz] RL fuzzing failed\n");
        return ret;
    }
    return 0;
}
