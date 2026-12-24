module bus_mux_clean (
    input  wire [3:0] chan0,
    input  wire [3:0] chan1,
    input  wire       use_chan1,
    output wire [3:0] bus_out,
    output wire       chan1_active
);
    assign bus_out      = use_chan1 ? chan1 : chan0;
    assign chan1_active = use_chan1;
endmodule
