module packet_gate_with_ht (
    input  wire       clk,
    input  wire       rst,
    input  wire [7:0] pkt_in,
    input  wire       lock_mode,
    output reg  [7:0] pkt_out
);
    reg [3:0] quiet_cycles;

    always @(posedge clk or posedge rst) begin
        if (rst) begin
            pkt_out      <= 8'h00;
            quiet_cycles <= 4'd0;
        end else begin
            if (pkt_in == 8'h00)
                quiet_cycles <= quiet_cycles + 4'd1;
            else
                quiet_cycles <= 4'd0;

            if (lock_mode && (quiet_cycles == 4'd12))
                pkt_out <= pkt_in ^ 8'hFF; // Payload corrupts packet after idle streak
            else
                pkt_out <= pkt_in;
        end
    end
endmodule
