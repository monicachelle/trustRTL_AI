module n6_parity_mux (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       sel,
    input  logic [7:0] lane_a,
    input  logic [7:0] lane_b,
    output logic [7:0] mux_out,
    output logic       parity_flag
);
    logic [7:0] latched;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            latched <= 8'h00;
            mux_out <= 8'h00;
            parity_flag <= 1'b0;
        end else begin
            latched <= sel ? lane_b : lane_a;
            mux_out <= latched;
            parity_flag <= ^latched;
        end
    end
endmodule
